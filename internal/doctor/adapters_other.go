//go:build !windows

package doctor

func detectConflictingAdapters() []string {
	return nil
}
