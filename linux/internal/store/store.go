package store

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/uri"
)

// RecoveryState records applied Linux routing/DNS/proxy changes so a crash
// or forced kill can be cleanly rolled back on the next startup.
type RecoveryState struct {
	VPNRoutesApplied    bool   `json:"vpn_routes_applied"`
	ServerIP            string `json:"server_ip,omitempty"`
	PhysicalDevice      string `json:"physical_device,omitempty"`
	PhysicalGateway     string `json:"physical_gateway,omitempty"`
	TunDevice           string `json:"tun_device,omitempty"`
	OriginalAllRpFilter string `json:"original_all_rp_filter,omitempty"`
	OriginalDevRpFilter string `json:"original_dev_rp_filter,omitempty"`
	DNSMode             string `json:"dns_mode,omitempty"` // "resolvectl" or "resolvconf"
	OriginalResolvConf  string `json:"original_resolv_conf,omitempty"`
	SystemProxyApplied  bool   `json:"system_proxy_applied"`
	OriginalGnomeMode   string `json:"original_gnome_mode,omitempty"`
}

type Store struct {
	Dir string
}

func resolveDesktopHome() string {
	if os.Geteuid() == 0 {
		if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" {
			if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
				return u.HomeDir
			}
			home := filepath.Join("/home", sudoUser)
			if info, err := os.Stat(home); err == nil && info.IsDir() {
				return home
			}
		}
		if pkUID := os.Getenv("PKEXEC_UID"); pkUID != "" {
			if u, err := user.LookupId(pkUID); err == nil && u.HomeDir != "" {
				return u.HomeDir
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	return ""
}

func DefaultDir() string {
	if home := resolveDesktopHome(); home != "" && os.Geteuid() == 0 {
		return filepath.Join(home, ".config", "pigtunnel")
	}
	if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
		return filepath.Join(cfg, "pigtunnel")
	}
	return filepath.Join(os.TempDir(), "pigtunnel-config")
}

func New(dir string) *Store {
	if dir == "" {
		dir = DefaultDir()
	}
	return &Store{Dir: dir}
}

func (s *Store) SaveLastProfile(p *uri.Profile) error {
	return s.writeJSONAtomic(filepath.Join(s.Dir, "profile.json"), p)
}

func (s *Store) LoadLastProfile() (*uri.Profile, error) {
	data, err := os.ReadFile(filepath.Join(s.Dir, "profile.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var p uri.Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) SaveRecovery(rec *RecoveryState) error {
	return s.writeJSONAtomic(filepath.Join(s.Dir, "recovery.json"), rec)
}

func (s *Store) LoadRecovery() (*RecoveryState, error) {
	data, err := os.ReadFile(filepath.Join(s.Dir, "recovery.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var rec RecoveryState
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) ClearRecovery() error {
	err := os.Remove(filepath.Join(s.Dir, "recovery.json"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (s *Store) writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
