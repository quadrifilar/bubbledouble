package config

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestLoadMigratesLegacyV1Config(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)

	legacyJSON := `{
  "version": 1,
  "enabled": true,
  "routing_mode": "all_proxy",
  "proxy_host": "203.0.113.5",
  "proxy_port": 1080,
  "antigravity_processes": ["Antigravity.exe", "custom_helper.exe"],
  "antigravity_path_regex": ["(?i)\\\\custom_ag\\\\"],
  "antigravity_launch_path": "C:\\Custom\\Antigravity.exe",
  "telegram_processes": ["Telegram.exe", "CustomTG.exe"],
  "vless_enabled": true,
  "active_vless_node_id": "vless-1",
  "direct_processes": ["Steam.exe"]
}`
	if err := os.WriteFile(store.Path(), []byte(legacyJSON), 0o644); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	cfg, err := store.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Version != 2 {
		t.Fatalf("expected version 2, got %d", cfg.Version)
	}
	if !cfg.WatchdogKillEnabled {
		t.Fatal("expected watchdog_kill_enabled defaulted to true on migration")
	}
	if !cfg.UseVPNExceptions {
		t.Fatal("expected use_vpn_exceptions=true when migrating legacy vless_enabled=true")
	}
	if !cfg.UseDirectExceptions {
		t.Fatal("expected use_direct_exceptions=true when migrating non-empty direct_processes")
	}
	if !slices.Contains(cfg.VPNProcesses, "CustomTG.exe") {
		t.Fatalf("expected telegram_processes migrated into vpn_processes, got %v", cfg.VPNProcesses)
	}
	if len(cfg.ProtectedApps) < 4 {
		t.Fatalf("expected default presets populated, got %d apps", len(cfg.ProtectedApps))
	}
	ag := cfg.ProtectedApps[0]
	if ag.ID != "antigravity" || !slices.Contains(ag.Processes, "custom_helper.exe") {
		t.Fatalf("legacy antigravity_processes lost during migration: %+v", ag)
	}
	if !slices.Contains(ag.PathRegexes, `(?i)\\custom_ag\\`) {
		t.Fatalf("legacy antigravity_path_regex lost during migration: %+v", ag)
	}
	if ag.LaunchPath != `C:\Custom\Antigravity.exe` {
		t.Fatalf("legacy antigravity_launch_path lost: %q", ag.LaunchPath)
	}

	// Verify migrated config was persisted on disk with v2 schema and cleared legacy keys.
	rawDisk, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatalf("read persisted config: %v", err)
	}
	var diskMap map[string]any
	if err := json.Unmarshal(rawDisk, &diskMap); err != nil {
		t.Fatalf("parse persisted config: %v", err)
	}
	if diskMap["version"] != float64(2) {
		t.Fatalf("expected persisted version 2, got %v", diskMap["version"])
	}
	if _, ok := diskMap["protected_apps"]; !ok {
		t.Fatal("expected persisted config to contain protected_apps")
	}
	if _, ok := diskMap["antigravity_processes"]; ok {
		t.Fatal("expected legacy antigravity_processes removed after migration")
	}
}

func TestLoadRespectsExplicitFalseInV2(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)

	v2JSON := `{
  "version": 2,
  "enabled": true,
  "routing_mode": "all_proxy",
  "watchdog_kill_enabled": false,
  "use_vpn_exceptions": false,
  "use_direct_exceptions": false,
  "vless_enabled": true,
  "vpn_processes": ["Telegram.exe"],
  "direct_processes": ["Steam.exe"],
  "protected_apps": [
    {
      "id": "antigravity",
      "name": "Antigravity",
      "enabled": true,
      "processes": ["Antigravity.exe"],
      "kill_on_failure": true
    }
  ]
}`
	if err := os.WriteFile(store.Path(), []byte(v2JSON), 0o644); err != nil {
		t.Fatalf("write v2 config: %v", err)
	}

	cfg, err := store.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.WatchdogKillEnabled {
		t.Fatal("explicit watchdog_kill_enabled=false should be respected")
	}
	if cfg.UseVPNExceptions {
		t.Fatal("explicit use_vpn_exceptions=false should be respected")
	}
	if cfg.UseDirectExceptions {
		t.Fatal("explicit use_direct_exceptions=false should be respected")
	}
}
