package engine

import (
	"strings"
	"testing"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/uri"
)

func TestBuildPingtunnelAndTun2SocksArgs(t *testing.T) {
	p2, err := uri.Parse("pingtunnel://203.0.113.10? lport=1080&mode=vpn&key=123456")
	if err != nil {
		t.Fatal(err)
	}
	p2.IcmpListenAddress = "192.0.2.50"
	a2, err := BuildPingtunnelArgs(p2, 1081)
	if err != nil {
		t.Fatal(err)
	}
	j2 := strings.Join(a2, " ")
	for _, want := range []string{"-type client", "-l 127.0.0.1:1081", "-s 203.0.113.10", "-sock5 1", "-key 123456", "-icmp_l 192.0.2.50", "-nolog 1"} {
		if !strings.Contains(j2, want) {
			t.Errorf("v2 args missing %q: %s", want, j2)
		}
	}

	p3, err := uri.Parse("pingtunnel://203.0.113.10?password=StrongPass99&encrypt=aes256")
	if err != nil {
		t.Fatal(err)
	}
	a3, err := BuildPingtunnelArgs(p3, 1081)
	if err != nil {
		t.Fatal(err)
	}
	j3 := strings.Join(a3, " ")
	for _, want := range []string{"-socks5", "-password StrongPass99", "-encrypt aes256", "-nolog"} {
		if !strings.Contains(j3, want) {
			t.Errorf("v3 args missing %q: %s", want, j3)
		}
	}
	if strings.Contains(formatArgsSafe(a3), "StrongPass99") {
		t.Errorf("formatArgsSafe leaked password")
	}

	t2s := strings.Join(BuildTun2SocksArgs("pigtun0", 1081, 1380), " ")
	for _, want := range []string{"-device tun://pigtun0", "-proxy socks5://127.0.0.1:1081", "-mtu 1380"} {
		if !strings.Contains(t2s, want) {
			t.Errorf("tun2socks args missing %q: %s", want, t2s)
		}
	}
}
