package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func TestProbeFamily(t *testing.T) {
	for input, want := range map[string]string{"": "4", "4": "4", "6": "6", "bogus": "4"} {
		t.Setenv("MITT_PROBE_FAMILY", input)
		if got := probeFamily(); got != want {
			t.Fatalf("family %q: got %q, want %q", input, got, want)
		}
	}
}

func TestHello(t *testing.T) {
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{"{\"op\":10,\"d\":{\"heartbeat_interval\":41250}}", true},
		{"{\"op\":10,\"d\":{}}", false},
		{"{\"op\":1,\"d\":{\"heartbeat_interval\":41250}}", false},
		{"invalid", false},
	} {
		client, server := net.Pipe()
		limit := time.Now().Add(2 * time.Second)
		client.SetDeadline(limit)
		server.SetDeadline(limit)
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			req, err := http.ReadRequest(reader)
			if err != nil || req.RequestURI != "/?v=10&encoding=json" {
				return
			}
			w := bufio.NewReadWriter(reader, bufio.NewWriter(server))
			websocket.Handler(func(ws *websocket.Conn) {
				websocket.Message.Send(ws, tc.body)
				var ack string
				websocket.Message.Receive(ws, &ack)
			}).ServeHTTP(hijack{server, w}, req)
		}()
		err := gatewayHello(client)
		client.Close()
		if (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.body, err)
		}
	}
}

type hijack struct {
	net.Conn
	rw *bufio.ReadWriter
}

func (h hijack) Hijack() (net.Conn, *bufio.ReadWriter, error) { return h.Conn, h.rw, nil }
func (h hijack) Header() http.Header                          { return http.Header{} }
func (h hijack) WriteHeader(int)                              {}

type pipe struct {
	*bytes.Reader
	*bytes.Buffer
}

func (p pipe) Read(b []byte) (int, error) { return p.Reader.Read(b) }
func TestGatewayAPI(t *testing.T) {
	for _, tc := range []struct {
		code  int
		body  string
		valid bool
	}{
		{200, "{\"url\":\"wss://gateway.discord.gg\"}", true},
		{404, "{\"url\":\"wss://gateway.discord.gg\"}", false},
		{200, "<html>blocked</html>", false},
	} {
		wire := fmt.Sprintf("HTTP/1.1 %d Test\r\nContent-Length: %d\r\n\r\n%s", tc.code, len(tc.body), tc.body)
		if err := apiGateway(pipe{bytes.NewReader([]byte(wire)), new(bytes.Buffer)}); (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.body, err)
		}
	}
}
