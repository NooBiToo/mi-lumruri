// A successful probe means a verified QUIC handshake with ALPN h3.
// Only local ports reserved by the router test queue may be used.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"net"
	"os"
	"strconv"
	"time"

	"golang.org/x/net/quic"
)

//go:embed roots.pem
var googleRoots []byte

func main() {
	if len(os.Args) != 2 || (os.Args[1] != "www.youtube.com" && os.Args[1] != "youtubei.googleapis.com") {
		os.Exit(2)
	}
	host := os.Args[1]
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(googleRoots) {
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		os.Exit(1)
	}
	for port := 61000; port <= 61099; port++ {
		ep, err := quic.Listen("udp4", "0.0.0.0:"+strconv.Itoa(port), nil)
		if err != nil {
			continue
		}
		conn, err := ep.Dial(ctx, "udp4", net.JoinHostPort(ips[0].String(), "443"), &quic.Config{TLSConfig: &tls.Config{ServerName: host, RootCAs: roots, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}})
		if err != nil {
			os.Exit(1)
		}
		conn.Abort(nil)
		return
	}
	os.Exit(2)
}
