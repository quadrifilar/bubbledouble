package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bubbledouble/bubbledouble/internal/subscription"
	"github.com/bubbledouble/bubbledouble/pkg/api"
)

const secretsFileName = "secrets.dpapi"

// Bundle contains all sensitive values encrypted at rest with Windows DPAPI (LOCAL_MACHINE).
type Bundle struct {
	Proxy           *api.ProxyCredentials    `json:"proxy,omitempty"`
	SubscriptionURL string                   `json:"subscription_url,omitempty"`
	VLESSNodes      []subscription.VLESSNode `json:"vless_nodes,omitempty"`
	ClashAPISecret  string                   `json:"clash_api_secret,omitempty"`
}

// Store persists encrypted secrets in C:\ProgramData\BubbleDouble\secrets.dpapi.
type Store struct {
	dataDir string
}

// NewStore creates a DPAPI-backed secret store.
func NewStore(dataDir string) *Store {
	if dataDir == "" {
		dataDir = api.ProgramDataDir
	}
	return &Store{dataDir: dataDir}
}

func (s *Store) Path() string {
	return filepath.Join(s.dataDir, secretsFileName)
}

// Load decrypts and returns the stored secret bundle. Returns empty Bundle if missing.
func (s *Store) Load() (Bundle, error) {
	var b Bundle
	ciphertext, err := os.ReadFile(s.Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return b, nil
		}
		return b, fmt.Errorf("read secrets file: %w", err)
	}
	plaintext, err := unprotectBytes(ciphertext)
	if err != nil {
		return b, fmt.Errorf("decrypt secrets: %w", err)
	}
	if err := json.Unmarshal(plaintext, &b); err != nil {
		return b, fmt.Errorf("parse decrypted secrets: %w", err)
	}
	return b, nil
}

// Save encrypts and atomically writes secrets.dpapi with restrictive OS ACLs.
func (s *Store) Save(b Bundle) error {
	if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
		return fmt.Errorf("create secrets dir: %w", err)
	}
	plaintext, err := json.Marshal(b)
	if err != nil {
		return fmt.Errorf("marshal secrets: %w", err)
	}
	ciphertext, err := protectBytes(plaintext)
	if err != nil {
		return fmt.Errorf("encrypt secrets: %w", err)
	}
	tmp := s.Path() + ".tmp"
	if err := os.WriteFile(tmp, ciphertext, 0o600); err != nil {
		return fmt.Errorf("write temp secrets: %w", err)
	}
	if err := RestrictFileACL(tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("set secrets ACL: %w", err)
	}
	if err := os.Rename(tmp, s.Path()); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit secrets: %w", err)
	}
	return nil
}
