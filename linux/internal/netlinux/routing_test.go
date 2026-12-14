package netlinux

import "testing"

func TestParseDefaultRoutesAndBypassVirtual(t *testing.T) {
	sample := `
default via 10.20.0.2 dev singbox_tun metric 0
default via 192.168.1.1 dev wlan0 proto dhcp src 192.168.1.42 metric 600
default via 192.168.0.1 dev enp3s0 proto dhcp src 192.168.0.15 metric 100
default via 172.17.0.1 dev docker0 metric 50
`
	routes := ParseDefaultRoutes(sample)
	if len(routes) != 4 {
		t.Fatalf("expected 4 routes, got %d", len(routes))
	}
	best, bypassed, virt, ok := SelectBestPhysicalDefault(routes, "pigtun0")
	if !ok {
		t.Fatal("expected physical route")
	}
	if !bypassed || virt != "singbox_tun" {
		t.Fatalf("expected bypassed=true virt=singbox_tun, got %v %q", bypassed, virt)
	}
	if best.Device != "enp3s0" || best.Gateway != "192.168.0.1" || best.SrcIP != "192.168.0.15" {
		t.Fatalf("unexpected best physical route: %+v", best)
	}
}

func TestParseDNSServers(t *testing.T) {
	dns := ParseDNSServers("9.9.9.9, 1.1.1.1 invalid")
	if len(dns) != 2 || dns[0] != "9.9.9.9" || dns[1] != "1.1.1.1" {
		t.Fatalf("unexpected DNS list: %v", dns)
	}
	fallback := ParseDNSServers("")
	if len(fallback) != 2 || fallback[0] != "1.1.1.1" {
		t.Fatalf("unexpected fallback DNS: %v", fallback)
	}
}
