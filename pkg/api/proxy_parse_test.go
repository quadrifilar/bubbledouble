package api

import "testing"

func TestParseProxyString(t *testing.T) {
	t.Run("user pass with @ and BOM", func(t *testing.T) {
		creds, err := ParseProxyString("\uFEFFsocks5://alice:p@ss:word@203.0.113.10:1080")
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if creds.Host != "203.0.113.10" || creds.Port != 1080 {
			t.Fatalf("unexpected host/port: %+v", creds)
		}
		if creds.Username != "alice" || creds.Password != "p@ss:word" {
			t.Fatalf("unexpected creds: user=%q pass=%q", creds.Username, creds.Password)
		}
	})

	t.Run("host port only", func(t *testing.T) {
		creds, err := ParseProxyString("198.51.100.5:8080")
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if creds.Host != "198.51.100.5" || creds.Port != 8080 || creds.Username != "" {
			t.Fatalf("unexpected creds: %+v", creds)
		}
	})

	t.Run("reject invalid port", func(t *testing.T) {
		if _, err := ParseProxyString("user:pass@1.2.3.4:99999"); err == nil {
			t.Fatal("expected error for port > 65535")
		}
	})
}

func TestValidateDirectExceptions(t *testing.T) {
	if err := ValidateDirectExceptions([]string{"notepad.exe"}, []string{"gosuslugi.ru"}); err != nil {
		t.Fatalf("expected valid direct exceptions, got %v", err)
	}
	if err := ValidateDirectExceptions([]string{"Antigravity.exe"}, nil); err == nil {
		t.Fatal("expected error when adding active protected app Antigravity to direct exceptions")
	}
	if err := ValidateDirectExceptions(nil, []string{"*.googleapis.com"}); err == nil {
		t.Fatal("expected error when adding googleapis.com while Antigravity preset is active")
	}

	// When Antigravity preset is disabled and Claude preset is enabled, googleapis.com is allowed while claude.ai is blocked!
	cfg := DefaultConfig()
	cfg.ProtectedApps[0].Enabled = false // Antigravity off
	cfg.ProtectedApps[1].Enabled = true  // Claude on
	if err := cfg.ValidateDirectExceptionsForConfig(nil, []string{"googleapis.com"}); err != nil {
		t.Fatalf("googleapis.com should be allowed when Antigravity preset is disabled, got %v", err)
	}
	if err := cfg.ValidateDirectExceptionsForConfig([]string{"Claude.exe"}, nil); err == nil {
		t.Fatal("Claude.exe must be blocked from direct exceptions when Claude preset is enabled")
	}
	if err := cfg.ValidateDirectExceptionsForConfig(nil, []string{"api.anthropic.com"}); err == nil {
		t.Fatal("api.anthropic.com must be blocked from direct exceptions when Claude preset is enabled")
	}
}
