//go:build !windows

package service

func detectActiveRDPClientCIDRs() []string {
	return nil
}
