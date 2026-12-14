package uri

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type TunnelMode string

const (
	ModeVPN         TunnelMode = "vpn"
	ModeProxy       TunnelMode = "proxy"
	ModeSystemProxy TunnelMode = "system_proxy"
)

type ProtocolVersion string

const (
	ProtoV2 ProtocolVersion = "v2"
	ProtoV3 ProtocolVersion = "v3"
)

// Profile represents a parsed pingtunnel:// connection profile.
type Profile struct {
	Name              string          `json:"name"`
	ServerHost        string          `json:"server_host"`
	ServerPort        int             `json:"server_port,omitempty"`
	LocalPort         int             `json:"local_port"`
	Mode              TunnelMode      `json:"mode"`
	ProtocolVersion   ProtocolVersion `json:"protocol_version"`
	Key               *int            `json:"key,omitempty"`
	EncryptMode       string          `json:"encrypt_mode,omitempty"`
	EncryptKey        string          `json:"encrypt_key,omitempty"`
	DNSServers        string          `json:"dns_servers"`
	MTU               int             `json:"mtu"`
	TunDevice         string          `json:"tun_device"`
	IcmpListenAddress string          `json:"icmp_listen_address,omitempty"`
	TcpCompressBytes  int             `json:"tcp_compress_bytes,omitempty"`
}

func (p *Profile) DisplayName() string {
	if strings.TrimSpace(p.Name) != "" {
		return p.Name
	}
	return p.ServerAddress()
}

func (p *Profile) ServerAddress() string {
	if p.ServerPort > 0 {
		return fmt.Sprintf("%s:%d", p.ServerHost, p.ServerPort)
	}
	return p.ServerHost
}

func (p *Profile) InternalBackendSocksPort() int {
	if p.LocalPort < 1 || p.LocalPort > 65535 {
		return 1081
	}
	if p.LocalPort == 65535 {
		return 65534
	}
	return p.LocalPort + 1
}

func (p *Profile) Clone() *Profile {
	cp := *p
	if p.Key != nil {
		k := *p.Key
		cp.Key = &k
	}
	return &cp
}

func NormalizeEncryptMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "aes128", "aes256", "chacha20":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func (p *Profile) Validate() error {
	if strings.TrimSpace(p.ServerHost) == "" {
		return errors.New("не указан адрес сервера (ServerHost)")
	}
	if p.LocalPort < 1 || p.LocalPort > 65535 {
		return errors.New("локальный порт должен быть в диапазоне 1–65535")
	}
	if p.ServerPort < 0 || p.ServerPort > 65535 {
		return errors.New("порт сервера должен быть в диапазоне 1–65535")
	}
	if p.MTU < 576 || p.MTU > 1500 {
		return errors.New("MTU должен быть в диапазоне 576–1500")
	}

	enc := NormalizeEncryptMode(p.EncryptMode)
	if p.ProtocolVersion == ProtoV3 {
		if strings.TrimSpace(p.EncryptKey) == "" && p.Key == nil {
			return errors.New("для протокола v3 необходимо указать password")
		}
		return nil
	}

	if enc != "" {
		if strings.TrimSpace(p.EncryptKey) == "" {
			return fmt.Errorf("для режима шифрования %s необходимо указать encrypt_key", enc)
		}
	} else {
		if p.Key == nil {
			return errors.New("необходимо указать числовой key (или encrypt + encrypt_key)")
		}
		if *p.Key < 0 {
			return errors.New("key должен быть неотрицательным целым числом")
		}
	}
	return nil
}

// Parse parses a pingtunnel:// URI, tolerating accidental whitespace after '?' or around '&'.
func Parse(rawURI string) (*Profile, error) {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return nil, errors.New("пустая ссылка pingtunnel://")
	}

	const schemePrefix = "pingtunnel://"
	if len(trimmed) < len(schemePrefix) || !strings.EqualFold(trimmed[:len(schemePrefix)], schemePrefix) {
		return nil, errors.New("ссылка должна начинаться с pingtunnel://")
	}

	rest := trimmed[len(schemePrefix):]

	// Extract optional #fragment
	var name string
	if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
		frag := rest[hashIdx+1:]
		if unescaped, err := url.PathUnescape(frag); err == nil {
			name = strings.TrimSpace(unescaped)
		} else {
			name = strings.TrimSpace(frag)
		}
		rest = rest[:hashIdx]
	}

	// Split authority and query
	var authority, queryPart string
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		authority = strings.TrimSpace(rest[:qIdx])
		queryPart = strings.TrimSpace(rest[qIdx+1:])
	} else {
		authority = strings.TrimSpace(rest)
	}
	authority = strings.TrimRight(authority, "/")
	if authority == "" {
		return nil, errors.New("в ссылке не указан адрес сервера")
	}

	host, port, err := parseAuthority(authority)
	if err != nil {
		return nil, err
	}

	params := parseQueryTolerant(queryPart)

	p := &Profile{
		Name:            name,
		ServerHost:      host,
		ServerPort:      port,
		LocalPort:       1080,
		Mode:            ModeProxy,
		ProtocolVersion: ProtoV2,
		DNSServers:      "1.1.1.1, 8.8.8.8",
		MTU:             1380,
		TunDevice:       "pigtun0",
	}

	if v := firstNonEmpty(params, "lport", "local_port", "port"); v != "" {
		lp, err := strconv.Atoi(v)
		if err != nil || lp < 1 || lp > 65535 {
			return nil, fmt.Errorf("некорректный lport: %q", v)
		}
		p.LocalPort = lp
	}

	if v := firstNonEmpty(params, "mode"); v != "" {
		switch strings.ToLower(v) {
		case "vpn":
			p.Mode = ModeVPN
		case "system_proxy", "sysproxy", "system":
			p.Mode = ModeSystemProxy
		default:
			p.Mode = ModeProxy
		}
	}

	if v := firstNonEmpty(params, "dns"); v != "" {
		p.DNSServers = v
	}
	if v := firstNonEmpty(params, "mtu"); v != "" {
		if m, err := strconv.Atoi(v); err == nil && m >= 576 && m <= 1500 {
			p.MTU = m
		}
	}
	if v := firstNonEmpty(params, "tun", "tun_device"); v != "" {
		p.TunDevice = v
	}
	if v := firstNonEmpty(params, "icmp_l"); v != "" {
		p.IcmpListenAddress = v
	}
	if v := firstNonEmpty(params, "tcp_gz"); v != "" {
		if gz, err := strconv.Atoi(v); err == nil && gz >= 0 {
			p.TcpCompressBytes = gz
		}
	}

	if enc := firstNonEmpty(params, "encrypt", "encrypt_mode"); enc != "" {
		norm := NormalizeEncryptMode(enc)
		if norm == "" {
			return nil, fmt.Errorf("неподдерживаемый режим шифрования: %q (ожидается aes128, aes256 или chacha20)", enc)
		}
		p.EncryptMode = norm
	}

	if pass := firstNonEmpty(params, "password", "pass"); pass != "" {
		p.ProtocolVersion = ProtoV3
		p.EncryptKey = pass
	} else {
		if ek := firstNonEmpty(params, "encrypt_key", "encrypt-key"); ek != "" {
			p.EncryptKey = ek
		}
		if kv := firstNonEmpty(params, "key"); kv != "" {
			k, err := strconv.Atoi(kv)
			if err != nil || k < 0 {
				return nil, fmt.Errorf("key для протокола v2 должен быть неотрицательным числом: %q", kv)
			}
			p.Key = &k
		}
	}

	if protoVer := strings.ToLower(firstNonEmpty(params, "proto", "version")); protoVer == "v3" || protoVer == "3" {
		p.ProtocolVersion = ProtoV3
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// ToURI serializes a Profile back to a canonical pingtunnel:// URI.
func ToURI(p *Profile) string {
	var q []string
	q = append(q, fmt.Sprintf("lport=%d", p.LocalPort))
	q = append(q, "mode="+string(p.Mode))

	if p.ProtocolVersion == ProtoV3 {
		pass := p.EncryptKey
		if pass == "" && p.Key != nil {
			pass = strconv.Itoa(*p.Key)
		}
		q = append(q, "password="+url.QueryEscape(pass))
		if enc := NormalizeEncryptMode(p.EncryptMode); enc != "" {
			q = append(q, "encrypt="+enc)
		}
	} else {
		if enc := NormalizeEncryptMode(p.EncryptMode); enc != "" && p.EncryptKey != "" {
			q = append(q, "encrypt="+enc)
			q = append(q, "encrypt_key="+url.QueryEscape(p.EncryptKey))
		} else if p.Key != nil {
			q = append(q, fmt.Sprintf("key=%d", *p.Key))
		}
	}

	if p.DNSServers != "" && p.DNSServers != "1.1.1.1, 8.8.8.8" {
		q = append(q, "dns="+url.QueryEscape(p.DNSServers))
	}
	if p.MTU > 0 && p.MTU != 1380 {
		q = append(q, fmt.Sprintf("mtu=%d", p.MTU))
	}
	if p.TunDevice != "" && p.TunDevice != "pigtun0" {
		q = append(q, "tun="+url.QueryEscape(p.TunDevice))
	}

	base := "pingtunnel://" + p.ServerAddress() + "?" + strings.Join(q, "&")
	if strings.TrimSpace(p.Name) != "" {
		base += "#" + url.PathEscape(strings.TrimSpace(p.Name))
	}
	return base
}

func parseAuthority(authority string) (string, int, error) {
	// IPv6 literal [::1]:port
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return "", 0, errors.New("некорректный IPv6-адрес сервера")
		}
		host := authority[1:end]
		rest := authority[end+1:]
		if strings.HasPrefix(rest, ":") {
			port, err := strconv.Atoi(rest[1:])
			if err != nil || port < 1 || port > 65535 {
				return "", 0, fmt.Errorf("некорректный порт сервера: %q", rest[1:])
			}
			return host, port, nil
		}
		return host, 0, nil
	}

	if colon := strings.LastIndexByte(authority, ':'); colon >= 0 {
		host := strings.TrimSpace(authority[:colon])
		portStr := strings.TrimSpace(authority[colon+1:])
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("некорректный порт сервера: %q", portStr)
		}
		return host, port, nil
	}

	return authority, 0, nil
}

func parseQueryTolerant(query string) map[string]string {
	out := make(map[string]string)
	if query == "" {
		return out
	}
	for _, pair := range strings.Split(query, "&") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		eq := strings.IndexByte(pair, '=')
		if eq < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(pair[:eq]))
		v := strings.TrimSpace(pair[eq+1:])
		if dec, err := url.QueryUnescape(v); err == nil {
			v = strings.TrimSpace(dec)
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

func firstNonEmpty(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(m[k]); v != "" {
			return v
		}
	}
	return ""
}
