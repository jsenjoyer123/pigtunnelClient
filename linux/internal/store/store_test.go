package store

import (
	"testing"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/uri"
)

func TestStoreSaveLoadAndRecovery(t *testing.T) {
	s := New(t.TempDir())
	p, err := uri.Parse("pingtunnel://203.0.113.10?lport=1080&mode=vpn&key=123456")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveLastProfile(p); err != nil {
		t.Fatal(err)
	}
	loaded, err := s.LoadLastProfile()
	if err != nil || loaded == nil {
		t.Fatalf("LoadLastProfile failed: %v", err)
	}
	if loaded.ServerHost != "203.0.113.10" || loaded.Key == nil || *loaded.Key != 123456 {
		t.Fatalf("unexpected loaded profile: %+v", loaded)
	}

	rec := &RecoveryState{
		VPNRoutesApplied: true,
		ServerIP:         "203.0.113.10",
		PhysicalDevice:   "wlan0",
		PhysicalGateway:  "192.0.2.1",
		TunDevice:        "pigtun0",
	}
	if err := s.SaveRecovery(rec); err != nil {
		t.Fatal(err)
	}
	loadedRec, err := s.LoadRecovery()
	if err != nil || loadedRec == nil || !loadedRec.VPNRoutesApplied || loadedRec.PhysicalDevice != "wlan0" {
		t.Fatalf("unexpected recovery state: %+v, err=%v", loadedRec, err)
	}
	if err := s.ClearRecovery(); err != nil {
		t.Fatal(err)
	}
	after, err := s.LoadRecovery()
	if err != nil || after != nil {
		t.Fatalf("expected nil after ClearRecovery, got %+v, err=%v", after, err)
	}
}
