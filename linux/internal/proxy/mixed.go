package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MixedServer accepts both SOCKS5 and HTTP/HTTPS CONNECT proxy traffic on one
// local port and forwards everything to pingtunnel's backend SOCKS5 listener.
type MixedServer struct {
	listenPort  int
	backendPort int
	logFn       func(string)

	ln       net.Listener
	mu       sync.Mutex
	closed   bool
	wg       sync.WaitGroup
	rxBytes  atomic.Int64
	txBytes  atomic.Int64
	conns    atomic.Int64
}

func NewMixedServer(listenPort, backendPort int, logFn func(string)) *MixedServer {
	return &MixedServer{
		listenPort:  listenPort,
		backendPort: backendPort,
		logFn:       logFn,
	}
}

func (s *MixedServer) Start() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.listenPort))
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.closed = false
	s.mu.Unlock()

	if s.logFn != nil {
		s.logFn(fmt.Sprintf("Смешанный прокси (SOCKS5 + HTTP) запущен на 127.0.0.1:%d", s.listenPort))
	}

	s.wg.Add(1)
	go s.acceptLoop(ln)
	return nil
}

func (s *MixedServer) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *MixedServer) Stats() (rx, tx, active int64) {
	return s.rxBytes.Load(), s.txBytes.Load(), s.conns.Load()
}

func (s *MixedServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	s.wg.Wait()
	return err
}

func (s *MixedServer) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			s.handleConn(conn)
		}(c)
	}
}

func (s *MixedServer) handleConn(client net.Conn) {
	defer client.Close()
	s.conns.Add(1)
	defer s.conns.Add(-1)

	br := bufio.NewReader(client)
	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
	first, err := br.Peek(1)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	if first[0] == 0x05 {
		s.handleSocks5Passthrough(client, br)
	} else {
		s.handleHTTP(client, br)
	}
}

func (s *MixedServer) handleSocks5Passthrough(client net.Conn, br *bufio.Reader) {
	upstream, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", s.backendPort), 5*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	s.relay(client, br, upstream)
}

func (s *MixedServer) handleHTTP(client net.Conn, br *bufio.Reader) {
	reqLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	reqLine = strings.TrimRight(reqLine, "\r\n")
	parts := strings.SplitN(reqLine, " ", 3)
	if len(parts) < 3 {
		return
	}
	method, target, version := parts[0], parts[1], parts[2]

	var headers []string
	var hostHeader string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "proxy-connection:") {
			continue
		}
		if strings.HasPrefix(lower, "host:") {
			hostHeader = strings.TrimSpace(trimmed[5:])
		}
		headers = append(headers, trimmed)
	}

	if strings.EqualFold(method, "CONNECT") {
		host, port := splitHostPortDefault(target, 443)
		upstream, err := DialSocks5(context.Background(), s.backendPort, host, port, 10*time.Second)
		if err != nil {
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
			return
		}
		defer upstream.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		s.relay(client, br, upstream)
		return
	}

	// Plain HTTP proxy request (absolute URI)
	u, err := url.Parse(target)
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	hostPort := u.Host
	if hostPort == "" {
		hostPort = hostHeader
	}
	if hostPort == "" {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	host, port := splitHostPortDefault(hostPort, 80)
	upstream, err := DialSocks5(context.Background(), s.backendPort, host, port, 10*time.Second)
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstream.Close()

	relPath := u.RequestURI()
	if relPath == "" {
		relPath = "/"
	}
	var sb strings.Builder
	sb.WriteString(method)
	sb.WriteByte(' ')
	sb.WriteString(relPath)
	sb.WriteByte(' ')
	sb.WriteString(version)
	sb.WriteString("\r\n")
	for _, h := range headers {
		sb.WriteString(h)
		sb.WriteString("\r\n")
	}
	sb.WriteString("Connection: close\r\n\r\n")
	if _, err := io.WriteString(upstream, sb.String()); err != nil {
		return
	}
	s.relay(client, br, upstream)
}

func (s *MixedServer) relay(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstream, clientReader)
		s.txBytes.Add(n)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, upstream)
		s.rxBytes.Add(n)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	wg.Wait()
}

// DialSocks5 performs a SOCKS5 no-auth CONNECT handshake against 127.0.0.1:<socksPort>.
func DialSocks5(ctx context.Context, socksPort int, targetHost string, targetPort int, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", socksPort))
	if err != nil {
		return nil, err
	}

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatch:
		}
	}()

	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	// Greeting: VER=5, NMETHODS=1, NO AUTH(0)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 handshake rejected: %v", resp)
	}

	// CONNECT request
	var req []byte
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(targetHost) > 255 {
			_ = conn.Close()
			return nil, errors.New("hostname too long for SOCKS5")
		}
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, []byte(targetHost)...)
	}
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(targetPort))
	req = append(req, portBuf...)

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 CONNECT failed (rep=0x%02x)", hdr[1])
	}

	var addrLen int
	switch hdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			_ = conn.Close()
			return nil, err
		}
		addrLen = int(lb[0])
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unknown SOCKS5 ATYP 0x%02x", hdr[3])
	}
	discard := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, discard); err != nil {
		_ = conn.Close()
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func splitHostPortDefault(raw string, defaultPort int) (string, int) {
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if pn, err := strconv.Atoi(p); err == nil && pn > 0 && pn <= 65535 {
			return h, pn
		}
		return h, defaultPort
	}
	return strings.Trim(raw, "[]"), defaultPort
}
