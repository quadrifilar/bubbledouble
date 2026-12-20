//go:build !windows

package wfp

import "fmt"

type Manager struct{}

func NewManager() *Manager { return &Manager{} }

func (m *Manager) Apply(_ Policy) error {
	return fmt.Errorf("WFP kill-switch is only supported on Windows")
}

func (m *Manager) RemoveAll() error {
	return fmt.Errorf("WFP kill-switch is only supported on Windows")
}

func (m *Manager) Status() (Status, error) {
	return Status{Active: false, FilterCount: 0}, nil
}
