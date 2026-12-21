package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/net/websocket"
)

// Bind before TLS, so both checks use the same test queue as curl. Keep one
// deadline for DNS, TCP, certificate verification, upgrade and the first frame.
func discord(mode string) error {
	host := "discord.com"
	if mode == "discord-gateway" {
		host = "gateway.discord.gg"
	}
	deadline := time.Now().Add(10 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip"+probeFamily(), host)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return errors.New("no address for selected IP family")
	}
	dst := net.JoinHostPort(ips[0].String(), "443")
	// Do not immediately reuse the same NAT tuple after a failed strategy.
	first := rand.IntN(100)
	for n := 0; n < 100; n++ {
		port := 61000 + (first+n)%100
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{Port: port}}
		raw, err := dialer.DialContext(ctx, "tcp"+probeFamily(), dst)
		if err != nil {
			var op *net.OpError
			if errors.As(err, &op) && op.Source != nil && !op.Timeout() && ctx.Err() == nil {
				var sys *os.SyscallError
				if errors.As(err, &sys) && sys.Syscall == "bind" {
					continue
				}
			}
			return err
		}
		defer raw.Close()
		if err := raw.SetDeadline(deadline); err != nil {
			return err
		}
		conn := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
		if err := conn.HandshakeContext(ctx); err != nil {
			return err
		}
		if mode == "discord-gateway" {
			return gatewayHello(conn)
		}
		return apiGateway(conn)
	}
	return errors.New("no free test port")
}

func apiGateway(conn io.ReadWriter) error {
	req, err := http.NewRequest("GET", "https://discord.com/api/v10/gateway", nil)
	if err != nil {
		return err
	}
	req.Close = true
	if err = req.Write(conn); err != nil {
		return err
	}
	res, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 32768)), req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("gateway API: %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil {
		return err
	}
	var answer struct{ URL string }
	if len(body) > 4096 || json.Unmarshal(body, &answer) != nil || (answer.URL != "wss://gateway.discord.gg" && answer.URL != "wss://gateway.discord.gg/") {
		return errors.New("invalid gateway API response")
	}
	return nil
}

// No Identify or account token. A successful upgrade alone is insufficient.
func gatewayHello(conn io.ReadWriteCloser) error {
	cfg, err := websocket.NewConfig("wss://gateway.discord.gg/?v=10&encoding=json", "https://discord.com")
	if err != nil {
		return err
	}
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		return err
	}
	defer ws.Close()
	ws.MaxPayloadBytes = 16384
	var event struct {
		Op int
		D  struct {
			Heartbeat int `json:"heartbeat_interval"`
		}
	}
	if err = websocket.JSON.Receive(ws, &event); err != nil {
		return err
	}
	if event.Op != 10 || event.D.Heartbeat <= 0 {
		return errors.New("expected Discord Hello")
	}
	return nil
}
