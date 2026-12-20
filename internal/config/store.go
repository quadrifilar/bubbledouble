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
		cfg.WatchdogFailThreshold = 1
	}
	if cfg.WatchdogProbeTarget == "" {
		cfg.WatchdogProbeTarget = "1.1.1.1:443"
	}
	if len(cfg.ProtectedApps) == 0 {
		cfg.ProtectedApps = cfg.EffectiveProtectedApps()
	}
	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("invalid config: %w", err)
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
