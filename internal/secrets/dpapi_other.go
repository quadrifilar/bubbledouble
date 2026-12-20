//go:build !windows

package secrets

// On non-Windows hosts (for running unit tests on Linux), secrets are stored as plain JSON
// with 0600 permissions. Windows builds always use dpapi_windows.go.
func protectBytes(plain []byte) ([]byte, error) {
	out := make([]byte, len(plain))
	copy(out, plain)
	return out, nil
}

func unprotectBytes(cipher []byte) ([]byte, error) {
	out := make([]byte, len(cipher))
	copy(out, cipher)
	return out, nil
}

// RestrictFileACL is a no-op on non-Windows hosts (mode 0600 is already enforced by os.WriteFile).
func RestrictFileACL(_ string) error {
	return nil
}

// RestrictDirACL is a no-op on non-Windows hosts (mode 0700 is already enforced by os.MkdirAll).
func RestrictDirACL(_ string) error {
	return nil
}
