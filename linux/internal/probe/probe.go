package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/proxy"
)

type Result struct {
	Success    bool   `json:"success"`
	ExternalIP string `json:"external_ip,omitempty"`
	Country    string `json:"country,omitempty"`
	ISP        string `json:"isp,omitempty"`
	LatencyMs  int64  `json:"latency_ms"`
	Message    string `json:"message"`
}

type endpoint struct {
	host string
	path string
	json bool
}

var endpoints = []endpoint{
	{host: "ip-api.com", path: "/json/?fields=status,country,isp,query", json: true},
	{host: "api.ipify.org", path: "/?format=json", json: true},
	{host: "ifconfig.me", path: "/ip", json: false},
}

var ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// ProbeViaSocks5 races 3 HTTP IP check endpoints over SOCKS5 with a strict hard timeout
// and parses responses incrementally without hanging for TCP FIN.
func ProbeViaSocks5(parent context.Context, socksPort int, hasServerPong bool, serverHost string, timeout time.Duration) Result {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	ch := make(chan Result, len(endpoints))
	for _, ep := range endpoints {
		go func(e endpoint) {
			res := probeSingle(ctx, socksPort, e, timeout)
			ch <- res
		}(ep)
	}

	var lastErr string
	for i := 0; i < len(endpoints); i++ {
		select {
		case r := <-ch:
			if r.Success {
				cancel()
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			}
			if r.Message != "" {
				lastErr = r.Message
			}
		case <-ctx.Done():
			i = len(endpoints) // break outer loop
		}
	}

	elapsed := time.Since(start).Milliseconds()
	if !hasServerPong {
		target := serverHost
		if target == "" {
			target = "сервер"
		}
		return Result{
			Success:   false,
			LatencyMs: elapsed,
			Message:   fmt.Sprintf("Сервер %s не отвечает на ICMP (0 pong). Проверьте key/шифрование, сеть или доступность ICMP.", target),
		}
	}
	if lastErr == "" {
		lastErr = "таймаут ожидания ответа"
	}
	return Result{
		Success:   false,
		LatencyMs: elapsed,
		Message:   fmt.Sprintf("Туннель не ответил за %d сек (%s).", int(timeout.Seconds()), lastErr),
	}
}

func probeSingle(ctx context.Context, socksPort int, ep endpoint, timeout time.Duration) Result {
	conn, err := proxy.DialSocks5(ctx, socksPort, ep.host, 80, timeout)
	if err != nil {
		return Result{Success: false, Message: err.Error()}
	}
	defer conn.Close()

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatch:
		}
	}()

	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: PingTunnelLinux/1.0\r\nConnection: close\r\n\r\n", ep.path, ep.host)
	if _, err := io.WriteString(conn, req); err != nil {
		return Result{Success: false, Message: err.Error()}
	}

	var buf strings.Builder
	chunk := make([]byte, 2048)
	for buf.Len() < 8192 {
		n, err := conn.Read(chunk)
		if n > 0 {
			buf.Write(chunk[:n])
			if parsed, ok := tryParseHTTPBody(buf.String(), ep.json); ok {
				return parsed
			}
		}
		if err != nil {
			break
		}
	}

	if parsed, ok := tryParseHTTPBody(buf.String(), ep.json); ok {
		return parsed
	}
	return Result{Success: false, Message: "некорректный ответ IP-сервиса"}
}

func tryParseHTTPBody(raw string, expectJSON bool) (Result, bool) {
	idx := strings.Index(raw, "\r\n\r\n")
	if idx < 0 {
		return Result{}, false
	}
	header := raw[:idx]
	if !strings.Contains(header, " 200 ") {
		return Result{}, false
	}
	body := strings.TrimSpace(raw[idx+4:])
	if body == "" {
		return Result{}, false
	}

	if expectJSON || strings.HasPrefix(body, "{") {
		start := strings.IndexByte(body, '{')
		end := strings.LastIndexByte(body, '}')
		if start < 0 || end <= start {
			return Result{}, false
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(body[start:end+1]), &doc); err != nil {
			return Result{}, false
		}
		ip, _ := doc["query"].(string)
		if ip == "" {
			ip, _ = doc["ip"].(string)
		}
		if net.ParseIP(strings.TrimSpace(ip)) == nil {
			return Result{}, false
		}
		country, _ := doc["country"].(string)
		isp, _ := doc["isp"].(string)
		msg := "IP: " + ip
		if country != "" {
			msg += " (" + country + ")"
		}
		return Result{
			Success:    true,
			ExternalIP: ip,
			Country:    country,
			ISP:        isp,
			Message:    msg,
		}, true
	}

	if m := ipv4Re.FindString(body); m != "" && net.ParseIP(m) != nil {
		return Result{
			Success:    true,
			ExternalIP: m,
			Message:    "IP: " + m,
		}, true
	}
	return Result{}, false
}
