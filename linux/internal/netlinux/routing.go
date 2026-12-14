package netlinux

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

// DefaultRoute represents a parsed `ip -4 route show default` entry.
type DefaultRoute struct {
	Gateway string
	Device  string
	SrcIP   string
	Metric  int
}

// PhysicalRouteInfo describes the real physical NIC used to reach the PingTunnel server.
type PhysicalRouteInfo struct {
	ServerIP          string
	Device            string
	Gateway           string
	LocalIP           string
	BypassedVirtual   bool
	VirtualDeviceName string
}

var virtualPrefixes = []string{
	"tun", "tap", "wg", "utun", "pigtun", "pingtunnel",
	"singbox", "sing-box", "clash", "mihomo", "karing", "xray", "v2ray", "nekobox",
	"tailscale", "ts", "warp", "cloudflare", "nordlynx", "proton", "mullvad",
	"docker", "br-", "virbr", "veth", "cni", "flannel", "kube", "podman", "lo",
}

// IsVirtualInterface detects VPN/TUN/container virtual adapters so we always route
// pingtunnel's server bypass through the real physical Ethernet/Wi-Fi interface.
func IsVirtualInterface(dev string, ownTunName string) bool {
	d := strings.ToLower(strings.TrimSpace(dev))
	if d == "" {
		return true
	}
	if ownTunName != "" && strings.EqualFold(d, strings.TrimSpace(ownTunName)) {
		return true
	}
	for _, p := range virtualPrefixes {
		if d == p || strings.HasPrefix(d, p) {
			return true
		}
	}
	return false
}

// ParseDefaultRoutes parses output of `ip -4 route show default` sorted by metric ascending.
func ParseDefaultRoutes(output string) []DefaultRoute {
	var routes []DefaultRoute
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "default" {
			continue
		}
		var r DefaultRoute
		for i := 1; i < len(fields)-1; i++ {
			switch fields[i] {
			case "via":
				r.Gateway = fields[i+1]
				i++
			case "dev":
				r.Device = fields[i+1]
				i++
			case "src":
				r.SrcIP = fields[i+1]
				i++
			case "metric":
				if m, err := strconv.Atoi(fields[i+1]); err == nil {
					r.Metric = m
				}
				i++
			}
		}
		if r.Device != "" {
			routes = append(routes, r)
		}
	}
	sort.SliceStable(routes, func(i, j int) bool {
		return routes[i].Metric < routes[j].Metric
	})
	return routes
}

// SelectBestPhysicalDefault chooses the lowest-metric non-virtual default route.
func SelectBestPhysicalDefault(routes []DefaultRoute, ownTun string) (best DefaultRoute, bypassedVirtual bool, virtualDev string, ok bool) {
	if len(routes) == 0 {
		return DefaultRoute{}, false, "", false
	}
	if IsVirtualInterface(routes[0].Device, ownTun) {
		bypassedVirtual = true
		virtualDev = routes[0].Device
	}
	for _, r := range routes {
		if !IsVirtualInterface(r.Device, ownTun) {
			return r, bypassedVirtual, virtualDev, true
		}
	}
	// Fallback: return first route if only virtual interfaces exist (e.g., container/VPS)
	return routes[0], false, "", true
}

// ParseDNSServers splits comma/whitespace-separated IPv4 DNS servers.
func ParseDNSServers(raw string) []string {
	raw = strings.ReplaceAll(raw, ",", " ")
	var out []string
	for _, tok := range strings.Fields(raw) {
		if ip := net.ParseIP(tok); ip != nil && ip.To4() != nil {
			out = append(out, ip.To4().String())
		}
	}
	if len(out) == 0 {
		return []string{"1.1.1.1", "8.8.8.8"}
	}
	return out
}
