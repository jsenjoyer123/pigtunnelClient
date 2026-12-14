//go:build !linux

package netlinux

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/store"
)

type Manager struct {
	logFn func(string)
}

func NewManager(logFn func(string)) *Manager {
	return &Manager{logFn: logFn}
}

func IsRoot() bool { return false }

func (m *Manager) ResolveServerIPv4(ctx context.Context, host string) (string, error) {
	if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil && ip.To4() != nil {
		return ip.To4().String(), nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return "", err
	}
	return ips[0].To4().String(), nil
}

func (m *Manager) FindPhysicalRoute(serverIP, ownTun string) (*PhysicalRouteInfo, error) {
	return nil, errors.New("Linux routing manager requires GOOS=linux")
}

func (m *Manager) AddServerBypassRoute(info *PhysicalRouteInfo) error {
	return errors.New("Linux routing manager requires GOOS=linux")
}

func (m *Manager) WaitForTunDevice(ctx context.Context, tunName string, timeout time.Duration) error {
	return errors.New("Linux routing manager requires GOOS=linux")
}

func (m *Manager) ConfigureTunAndRoutes(tunName string, mtu int, dnsRaw string, phys *PhysicalRouteInfo, rec *store.RecoveryState) error {
	return errors.New("Linux routing manager requires GOOS=linux")
}

func (m *Manager) TearDown(rec *store.RecoveryState) {}

func (m *Manager) EnableSystemProxy(port int, rec *store.RecoveryState) {}

func (m *Manager) RestoreSystemProxy(rec *store.RecoveryState) {}

func DirectICMPPing(ctx context.Context, physDev, targetIP string) (bool, string) {
	return false, "unsupported outside Linux"
}

func ReadInterfaceBytes(dev string) (rx, tx int64, ok bool) {
	return 0, 0, false
}
