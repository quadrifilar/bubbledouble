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
		t.Fatal("expected error when adding Antigravity to direct exceptions")
	}
	if err := ValidateDirectExceptions([]string{"Telegram.exe"}, nil); err == nil {
		t.Fatal("expected error when adding Telegram to direct exceptions")
	}
	if err := ValidateDirectExceptions(nil, []string{"*.googleapis.com"}); err == nil {
		t.Fatal("expected error when adding googleapis.com to direct exceptions")
	}
}
