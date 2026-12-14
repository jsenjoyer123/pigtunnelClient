package engine

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/uri"
)

// BuildPingtunnelArgs generates CLI arguments for pingtunnel v2 or v3.
func BuildPingtunnelArgs(p *uri.Profile, backendPort int) ([]string, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	listenAddr := fmt.Sprintf("127.0.0.1:%d", backendPort)
	var args []string

	if p.ProtocolVersion == uri.ProtoV3 {
		args = append(args, "-type", "client", "-l", listenAddr, "-s", p.ServerAddress(), "-socks5")
		pass := p.EncryptKey
		if pass == "" && p.Key != nil {
			pass = strconv.Itoa(*p.Key)
		}
		args = append(args, "-password", pass)
		if enc := uri.NormalizeEncryptMode(p.EncryptMode); enc != "" {
			args = append(args, "-encrypt", enc)
		}
		if strings.TrimSpace(p.IcmpListenAddress) != "" {
			args = append(args, "-icmp_l", strings.TrimSpace(p.IcmpListenAddress))
		}
		args = append(args, "-nolog")
		return args, nil
	}

	args = append(args, "-type", "client", "-l", listenAddr, "-s", p.ServerAddress(), "-sock5", "1", "-nolog", "1")
	if enc := uri.NormalizeEncryptMode(p.EncryptMode); enc != "" && strings.TrimSpace(p.EncryptKey) != "" {
		args = append(args, "-encrypt", enc, "-encrypt-key", p.EncryptKey)
	} else if p.Key != nil {
		args = append(args, "-key", strconv.Itoa(*p.Key))
	}
	if strings.TrimSpace(p.IcmpListenAddress) != "" {
		args = append(args, "-icmp_l", strings.TrimSpace(p.IcmpListenAddress))
	}
	if p.TcpCompressBytes > 0 {
		args = append(args, "-tcp_gz", strconv.Itoa(p.TcpCompressBytes))
	}
	return args, nil
}

// BuildTun2SocksArgs generates CLI arguments for xjasonlyu/tun2socks on Linux.
func BuildTun2SocksArgs(tunDevice string, backendSocksPort int, mtu int) []string {
	if tunDevice == "" {
		tunDevice = "pigtun0"
	}
	if mtu < 576 || mtu > 1500 {
		mtu = 1380
	}
	return []string{
		"-device", "tun://" + tunDevice,
		"-proxy", fmt.Sprintf("socks5://127.0.0.1:%d", backendSocksPort),
		"-mtu", strconv.Itoa(mtu),
		"-loglevel", "info",
	}
}

func formatArgsSafe(args []string) string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		out = append(out, args[i])
		if (args[i] == "-password" || args[i] == "-encrypt-key") && i+1 < len(args) {
			out = append(out, "******")
			i++
		}
	}
	return strings.Join(out, " ")
}
