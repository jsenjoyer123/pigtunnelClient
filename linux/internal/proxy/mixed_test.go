package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func startMockSocks5Echo(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				greet := make([]byte, 3)
				if _, err := io.ReadFull(conn, greet); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				hdr := make([]byte, 4)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				var alen int
				switch hdr[3] {
				case 1:
					alen = 4
				case 3:
					lb := make([]byte, 1)
					_, _ = io.ReadFull(conn, lb)
					alen = int(lb[0])
				case 4:
					alen = 16
				}
				rest := make([]byte, alen+2)
				_, _ = io.ReadFull(conn, rest)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func TestMixedServerHTTPConnectAndSocks5(t *testing.T) {
	backendPort, stopBackend := startMockSocks5Echo(t)
	defer stopBackend()

	// Pick free port
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mixedPort := tmpLn.Addr().(*net.TCPAddr).Port
	_ = tmpLn.Close()

	srv := NewMixedServer(mixedPort, backendPort, nil)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Test HTTP CONNECT through MixedServer
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	br := bufio.NewReader(c)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("expected HTTP 200, got %q err=%v", statusLine, err)
	}
	_, _ = br.ReadString('\n') // blank line
	_, _ = io.WriteString(c, "PING-HTTP")
	echo := make([]byte, 9)
	if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "PING-HTTP" {
		t.Fatalf("HTTP CONNECT echo mismatch: %q err=%v", string(echo), err)
	}
	_ = c.Close()

	// 2. Test SOCKS5 passthrough through MixedServer
	sc, err := DialSocks5(context.Background(), mixedPort, "example.com", 80, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(sc, "PING-S5")
	s5echo := make([]byte, 7)
	if _, err := io.ReadFull(sc, s5echo); err != nil || string(s5echo) != "PING-S5" {
		t.Fatalf("SOCKS5 echo mismatch: %q err=%v", string(s5echo), err)
	}
	_ = sc.Close()
}
