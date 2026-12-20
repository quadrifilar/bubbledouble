package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bubbledouble/bubbledouble/pkg/api"
)

const configFileName = "config.json"

// Store manages atomic persistence of non-secret Config.
type Store struct {
	dataDir string
}

// NewStore creates a Store backed by dataDir (default C:\ProgramData\BubbleDouble).
func NewStore(dataDir string) *Store {
	if dataDir == "" {
		dataDir = api.ProgramDataDir
	}
	return &Store{dataDir: dataDir}
}

func (s *Store) Path() string {
	return filepath.Join(s.dataDir, configFileName)
}

// Load reads config.json, returning DefaultConfig if the file does not yet exist.
func (s *Store) Load() (api.Config, error) {
	cfg := api.DefaultConfig()
	cfg.DataDir = s.dataDir

	raw, err := os.ReadFile(s.Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config: %w", err)
	}
	// Strip UTF-8 BOM defensively.
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		raw = raw[3:]
	}
	var rawKeys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawKeys); err != nil {
		return cfg, fmt.Errorf("parse config keys: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	if cfg.DataDir == "" {
		cfg.DataDir = s.dataDir
	}
	if cfg.RelaySocksAddr == "" {
		cfg.RelaySocksAddr = api.DefaultRelayS5
	}
	if cfg.RelayHTTPAddr == "" {
		cfg.RelayHTTPAddr = api.DefaultRelayH
	}
	if cfg.ClashAPIAddr == "" {
		cfg.ClashAPIAddr = api.DefaultClashAPI
	}
	if cfg.WatchdogIntervalSec <= 0 {
		cfg.WatchdogIntervalSec = 2
	}
	if cfg.WatchdogFailThreshold <= 0 {
		cfg.WatchdogFailThreshold = 2
	}
	if cfg.WatchdogProbeTarget == "" {
		cfg.WatchdogProbeTarget = "1.1.1.1:443"
	}

	migrated := false

	// Migrate legacy v1 configs that lack explicit "protected_apps".
	if _, hasProtected := rawKeys["protected_apps"]; !hasProtected || len(cfg.ProtectedApps) == 0 {
		apps := api.DefaultProtectedApps()
		if len(cfg.AntigravityProcesses) > 0 {
			apps[0].Processes = append([]string(nil), cfg.AntigravityProcesses...)
		}
		if len(cfg.AntigravityPathRegex) > 0 {
			apps[0].PathRegexes = append([]string(nil), cfg.AntigravityPathRegex...)
		}
		if cfg.AntigravityLaunchPath != "" {
			apps[0].LaunchPath = cfg.AntigravityLaunchPath
		}
		cfg.ProtectedApps = apps
		cfg.AntigravityProcesses = nil
		cfg.AntigravityPathRegex = nil
		cfg.AntigravityLaunchPath = ""
		migrated = true
	}

	// Default watchdog_kill_enabled to true when upgrading from legacy configs without this key.
	if _, hasWatchdogKill := rawKeys["watchdog_kill_enabled"]; !hasWatchdogKill {
		cfg.WatchdogKillEnabled = true
		migrated = true
	}

	// Migrate legacy telegram_processes into vpn_processes when vpn_processes is absent.
	if _, hasVPNProcs := rawKeys["vpn_processes"]; (!hasVPNProcs || len(cfg.VPNProcesses) == 0) && len(cfg.TelegramProcesses) > 0 {
		cfg.VPNProcesses = append([]string(nil), cfg.TelegramProcesses...)
		cfg.TelegramProcesses = nil
		migrated = true
	}

	// Preserve active VPN exceptions when upgrading from configs where vless_enabled=true predated use_vpn_exceptions.
	if _, hasUseVPN := rawKeys["use_vpn_exceptions"]; !hasUseVPN && cfg.VLESSEnabled && (len(cfg.EffectiveVPNProcesses()) > 0 || len(cfg.VPNDomains) > 0) {
		cfg.UseVPNExceptions = true
		migrated = true
	}

	// Preserve active direct exceptions when upgrading from configs predating use_direct_exceptions.
	if _, hasUseDirect := rawKeys["use_direct_exceptions"]; !hasUseDirect && (len(cfg.DirectProcesses) > 0 || len(cfg.DirectDomains) > 0) {
		cfg.UseDirectExceptions = true
		migrated = true
	}

	if cfg.Version < 2 {
		cfg.Version = 2
		migrated = true
	}

	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("invalid config: %w", err)
	}
	if migrated {
		_ = s.Save(cfg)
	}
	return cfg, nil
}

// Save validates and atomically writes config.json (UTF-8 without BOM).
func (s *Store) Save(cfg api.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(s.dataDir, 0o755); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	tmp := s.Path() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, s.Path()); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit config: %w", err)
	}
	return nil
}
