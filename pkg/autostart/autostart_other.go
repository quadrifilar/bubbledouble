//go:build !windows

package autostart

func IsUIEnabled() (bool, error) {
	return false, nil
}

func SetUIEnabled(_ bool, _ string) error {
	return nil
}

func IsServiceAutoStart(_ string) (bool, error) {
	return false, nil
}

func SetServiceAutoStart(_ string, _ bool) error {
	return nil
}
