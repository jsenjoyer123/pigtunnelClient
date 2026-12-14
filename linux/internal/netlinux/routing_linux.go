//go:build linux

package netlinux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/store"
)

const (
	tunIPCIDR = "198.18.0.1/15"
	tunGW     = "198.18.0.1"
)

type Manager struct {
	logFn func(string)
}

func NewManager(logFn func(string)) *Manager {
	return &Manager{logFn: logFn}
}

func (m *Manager) log(msg string) {
	if m.logFn != nil {
		m.logFn(msg)
	}
}

func IsRoot() bool {
	return os.Geteuid() == 0
}

// ResolveServerIPv4 resolves a hostname or IPv4 literal to an IPv4 string.
func (m *Manager) ResolveServerIPv4(ctx context.Context, host string) (string, error) {
	if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String(), nil
		}
		return "", fmt.Errorf("сервер %s не является IPv4-адресом", host)
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("не удалось разрешить IPv4 для %s: %w", host, err)
	}
	return ips[0].To4().String(), nil
}

// FindPhysicalRoute inspects Linux default routes and selects the best real physical NIC.
func (m *Manager) FindPhysicalRoute(serverIP, ownTun string) (*PhysicalRouteInfo, error) {
	out, err := exec.Command("ip", "-4", "route", "show", "default").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("ip route show default: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	routes := ParseDefaultRoutes(string(out))
	best, bypassed, virtName, ok := SelectBestPhysicalDefault(routes, ownTun)
	if !ok {
		return nil, errors.New("не найден маршрут по умолчанию (ip -4 route show default пуст)")
	}

	localIP := best.SrcIP
	if localIP == "" {
		localIP = detectDeviceIPv4(best.Device)
	}

	if bypassed {
		m.log(fmt.Sprintf("Обнаружен сторонний виртуальный адаптер '%s'. Выбран физический интерфейс %s (IP=%s, шлюз=%s).",
			virtName, best.Device, localIP, best.Gateway))
	} else {
		m.log(fmt.Sprintf("Физический маршрут до %s: dev=%s, IP=%s, шлюз=%s (metric=%d).",
			serverIP, best.Device, localIP, best.Gateway, best.Metric))
	}

	return &PhysicalRouteInfo{
		ServerIP:          serverIP,
		Device:            best.Device,
		Gateway:           best.Gateway,
		LocalIP:           localIP,
		BypassedVirtual:   bypassed,
		VirtualDeviceName: virtName,
	}, nil
}

// AddServerBypassRoute pins <serverIP>/32 directly to the physical NIC gateway to avoid VPN routing loops.
func (m *Manager) AddServerBypassRoute(info *PhysicalRouteInfo) error {
	if info == nil || info.ServerIP == "" || info.Device == "" {
		return errors.New("недостаточно данных для bypass-маршрута")
	}
	ip := net.ParseIP(info.ServerIP)
	if ip != nil && ip.IsLoopback() {
		return nil
	}

	args := []string{"-4", "route", "replace", info.ServerIP + "/32"}
	if info.Gateway != "" {
		args = append(args, "via", info.Gateway)
	}
	args = append(args, "dev", info.Device, "metric", "1")
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	m.log(fmt.Sprintf("Добавлен bypass-маршрут %s/32 -> via %s dev %s.", info.ServerIP, info.Gateway, info.Device))
	return nil
}

// WaitForTunDevice polls until tun2socks has created the TUN interface.
func (m *Manager) WaitForTunDevice(ctx context.Context, tunName string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := net.InterfaceByName(tunName); err == nil {
			m.log(fmt.Sprintf("TUN-интерфейс %s создан.", tunName))
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("TUN-интерфейс %s не появился за %s", tunName, timeout)
}

// ConfigureTunAndRoutes assigns IP/MTU/routes, disables strict rp_filter (critical on Arch/Manjaro),
// and sets up TCP-capable DNS (options use-vc / DNS-over-TLS) so DNS resolves reliably over PingTunnel.
func (m *Manager) ConfigureTunAndRoutes(tunName string, mtu int, dnsRaw string, phys *PhysicalRouteInfo, rec *store.RecoveryState) error {
	if mtu < 576 || mtu > 1500 {
		mtu = 1380
	}

	// 1. Save & disable reverse-path filtering on all, physical NIC, and TUN.
	// On Linux effective rp_filter = max(conf.all.rp_filter, conf.<dev>.rp_filter),
	// so Arch/Manjaro's strict all.rp_filter=1 MUST be set to 0 while VPN is active!
	if b, err := os.ReadFile("/proc/sys/net/ipv4/conf/all/rp_filter"); err == nil {
		rec.OriginalAllRpFilter = strings.TrimSpace(string(b))
	}
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/all/rp_filter", []byte("0\n"), 0o644)
	if phys != nil && phys.Device != "" {
		pPath := filepath.Join("/proc/sys/net/ipv4/conf", phys.Device, "rp_filter")
		if b, err := os.ReadFile(pPath); err == nil {
			rec.OriginalDevRpFilter = strings.TrimSpace(string(b))
		}
		_ = os.WriteFile(pPath, []byte("0\n"), 0o644)
	}
	_ = os.WriteFile(filepath.Join("/proc/sys/net/ipv4/conf", tunName, "rp_filter"), []byte("0\n"), 0o644)

	// 2. Configure TUN IP/MTU/UP and split-default routes (leaves original default untouched as fallback)
	cmds := [][]string{
		{"ip", "addr", "replace", tunIPCIDR, "dev", tunName},
		{"ip", "link", "set", "dev", tunName, "mtu", strconv.Itoa(mtu), "up"},
		{"ip", "-4", "route", "replace", "0.0.0.0/1", "dev", tunName, "metric", "1"},
		{"ip", "-4", "route", "replace", "128.0.0.0/1", "dev", tunName, "metric", "1"},
	}
	for _, c := range cmds {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w (%s)", strings.Join(c, " "), err, strings.TrimSpace(string(out)))
		}
	}
	m.log(fmt.Sprintf("Настроен TUN %s: IP=%s, MTU=%d, rp_filter=0, split-default 0.0.0.0/1 + 128.0.0.0/1.", tunName, tunIPCIDR, mtu))

	dnsList := ParseDNSServers(dnsRaw)
	m.applyDNS(tunName, dnsList, phys, rec)
	return nil
}

func (m *Manager) applyDNS(tunName string, dnsList []string, phys *PhysicalRouteInfo, rec *store.RecoveryState) {
	// Prefer systemd-resolved (resolvectl) ONLY if systemd-resolved is actually active.
	if _, err := exec.LookPath("resolvectl"); err == nil {
		if err := exec.Command("resolvectl", "status").Run(); err == nil {
			dnsArgs := append([]string{"dns", tunName}, dnsList...)
			if err := exec.Command("resolvectl", dnsArgs...).Run(); err == nil {
				_ = exec.Command("resolvectl", "dnsovertls", tunName, "yes").Run()
				_ = exec.Command("resolvectl", "domain", tunName, "~.").Run()
				_ = exec.Command("resolvectl", "default-route", tunName, "yes").Run()
				if phys != nil && phys.Device != "" {
					_ = exec.Command("resolvectl", "default-route", phys.Device, "no").Run()
				}
				_ = exec.Command("resolvectl", "flush-caches").Run()
				rec.DNSMode = "resolvectl"
				m.log(fmt.Sprintf("DNS настроен через systemd-resolved (DoT/TCP): %s.", strings.Join(dnsList, ", ")))
				return
			}
		}
	}

	// Fallback (Manjaro/Arch NetworkManager default): backup /etc/resolv.conf and enable
	// `options use-vc` (TCP DNS!) because UDP port 53 over ICMP/SOCKS5 is frequently dropped.
	if orig, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		rec.OriginalResolvConf = string(orig)
	}
	var sb strings.Builder
	sb.WriteString("# Managed by PingTunnel Client\n")
	for _, d := range dnsList {
		sb.WriteString("nameserver " + d + "\n")
	}
	sb.WriteString("options use-vc timeout:3 attempts:2\n")
	if err := os.WriteFile("/etc/resolv.conf", []byte(sb.String()), 0o644); err == nil {
		rec.DNSMode = "resolvconf"
		m.log(fmt.Sprintf("DNS записан в /etc/resolv.conf (TCP options use-vc): %s.", strings.Join(dnsList, ", ")))
	}
}

// TearDown cleanly removes TUN split-default routes, server /32 bypass, DNS, rp_filter, and GNOME proxy.
func (m *Manager) TearDown(rec *store.RecoveryState) {
	if rec == nil {
		return
	}
	if rec.VPNRoutesApplied {
		if rec.TunDevice != "" {
			_ = exec.Command("ip", "-4", "route", "del", "0.0.0.0/1", "dev", rec.TunDevice).Run()
			_ = exec.Command("ip", "-4", "route", "del", "128.0.0.0/1", "dev", rec.TunDevice).Run()
			if rec.DNSMode == "resolvectl" {
				_ = exec.Command("resolvectl", "revert", rec.TunDevice).Run()
				if rec.PhysicalDevice != "" {
					_ = exec.Command("resolvectl", "revert", rec.PhysicalDevice).Run()
				}
				_ = exec.Command("resolvectl", "flush-caches").Run()
			}
			_ = exec.Command("ip", "link", "del", rec.TunDevice).Run()
		}
		if rec.DNSMode == "resolvconf" && rec.OriginalResolvConf != "" {
			_ = os.WriteFile("/etc/resolv.conf", []byte(rec.OriginalResolvConf), 0o644)
		}
		if rec.ServerIP != "" {
			args := []string{"-4", "route", "del", rec.ServerIP + "/32"}
			if rec.PhysicalGateway != "" {
				args = append(args, "via", rec.PhysicalGateway)
			}
			if rec.PhysicalDevice != "" {
				args = append(args, "dev", rec.PhysicalDevice)
			}
			_ = exec.Command("ip", args...).Run()
		}
		if rec.OriginalAllRpFilter != "" {
			_ = os.WriteFile("/proc/sys/net/ipv4/conf/all/rp_filter", []byte(rec.OriginalAllRpFilter+"\n"), 0o644)
		}
		if rec.OriginalDevRpFilter != "" && rec.PhysicalDevice != "" {
			_ = os.WriteFile(filepath.Join("/proc/sys/net/ipv4/conf", rec.PhysicalDevice, "rp_filter"), []byte(rec.OriginalDevRpFilter+"\n"), 0o644)
		}
		m.log("Маршруты, rp_filter и DNS Linux восстановлены.")
	}

	if rec.SystemProxyApplied {
		m.RestoreSystemProxy(rec)
	}
}

// EnableSystemProxy configures GNOME system proxy (best-effort for desktop sessions).
func (m *Manager) EnableSystemProxy(port int, rec *store.RecoveryState) {
	if _, err := exec.LookPath("gsettings"); err != nil {
		m.log("gsettings не найден — используйте прокси вручную: 127.0.0.1:" + strconv.Itoa(port))
		return
	}
	if orig, err := exec.Command("gsettings", "get", "org.gnome.system.proxy", "mode").Output(); err == nil {
		rec.OriginalGnomeMode = strings.Trim(strings.TrimSpace(string(orig)), "'\"")
	}
	pStr := strconv.Itoa(port)
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", "manual").Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.http", "host", "127.0.0.1").Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.http", "port", pStr).Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.https", "host", "127.0.0.1").Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.https", "port", pStr).Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.socks", "host", "127.0.0.1").Run()
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy.socks", "port", pStr).Run()
	rec.SystemProxyApplied = true
	m.log("Системный прокси GNOME включён: 127.0.0.1:" + pStr)
}

func (m *Manager) RestoreSystemProxy(rec *store.RecoveryState) {
	if _, err := exec.LookPath("gsettings"); err != nil {
		return
	}
	mode := rec.OriginalGnomeMode
	if mode == "" {
		mode = "none"
	}
	_ = exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", mode).Run()
	m.log("Системный прокси GNOME восстановлен (" + mode + ").")
}

// DirectICMPPing runs a quick 1-packet system ping pinned to physDev for diagnostics.
func DirectICMPPing(ctx context.Context, physDev, targetIP string) (bool, string) {
	args := []string{"-4", "-c", "1", "-W", "2"}
	if physDev != "" {
		args = append(args, "-I", physDev)
	}
	args = append(args, targetIP)
	out, err := exec.CommandContext(ctx, "ping", args...).CombinedOutput()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "time=") {
				if idx := strings.Index(line, "time="); idx >= 0 {
					return true, strings.TrimSpace(line[idx:])
				}
			}
		}
		return true, "OK"
	}
	return false, "нет ответа"
}

// ReadInterfaceBytes reads live RX/TX byte counters from /sys/class/net/<dev>/statistics.
func ReadInterfaceBytes(dev string) (rx, tx int64, ok bool) {
	if dev == "" {
		return 0, 0, false
	}
	base := filepath.Join("/sys/class/net", dev, "statistics")
	rb, err1 := os.ReadFile(filepath.Join(base, "rx_bytes"))
	tb, err2 := os.ReadFile(filepath.Join(base, "tx_bytes"))
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	r, err1 := strconv.ParseInt(strings.TrimSpace(string(rb)), 10, 64)
	t, err2 := strconv.ParseInt(strings.TrimSpace(string(tb)), 10, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return r, t, true
}

func detectDeviceIPv4(dev string) string {
	iface, err := net.InterfaceByName(dev)
	if err != nil {
		return ""
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
				return ip4.String()
			}
		}
	}
	return ""
}
