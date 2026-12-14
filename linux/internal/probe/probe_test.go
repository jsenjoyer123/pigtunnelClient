package probe

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestProbeParsesJSONWithoutWaitingForEOF(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 3)
				_, _ = io.ReadFull(conn, buf)
				_, _ = conn.Write([]byte{0x05, 0x00})
				hdr := make([]byte, 4)
				_, _ = io.ReadFull(conn, hdr)
				alen := 4
				if hdr[3] == 3 {
					lb := make([]byte, 1)
					_, _ = io.ReadFull(conn, lb)
					alen = int(lb[0])
				}
				_, _ = io.ReadFull(conn, make([]byte, alen+2))
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

				_, _ = conn.Read(make([]byte, 512))
				body := `{"status":"success","country":"Finland","isp":"TestISP","query":"203.0.113.10"}`
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
				_, _ = io.WriteString(conn, resp)
				// Keep socket open intentionally (simulate no FIN)
				time.Sleep(10 * time.Second)
			}(c)
		}
	}()

	t0 := time.Now()
	res := ProbeViaSocks5(context.Background(), port, true, "203.0.113.10", 4*time.Second)
	if !res.Success {
		t.Fatalf("expected success, got: %+v", res)
	}
	if res.ExternalIP != "203.0.113.10" || res.Country != "Finland" {
		t.Fatalf("unexpected probe result: %+v", res)
	}
	if time.Since(t0) > 2*time.Second {
		t.Fatalf("took too long (EOF hang?): %v", time.Since(t0))
	}
}

func TestProbeHardTimeoutOnBlackhole(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(10 * time.Second)
			}(c)
		}
	}()

	t0 := time.Now()
	res := ProbeViaSocks5(context.Background(), port, false, "203.0.113.10", 1500*time.Millisecond)
	if res.Success {
		t.Fatalf("expected failure on blackhole")
	}
	if time.Since(t0) > 3*time.Second {
		t.Fatalf("hard timeout exceeded: %v", time.Since(t0))
	}
}
