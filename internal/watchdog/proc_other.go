//go:build !windows

package watchdog

import (
	"path/filepath"
	"regexp"
	"strings"
)

type ProcessEntry struct {
	PID  uint32
	PPID uint32
	Name string
	Path string
}

func SnapshotProcesses() ([]ProcessEntry, error) {
	return nil, nil
}

// FindMatchingTrees is shared logic usable in Linux unit tests too.
func FindMatchingTrees(procs []ProcessEntry, names []string, pathRegexes []string) []ProcessEntry {
	nameSet := make(map[string]bool, len(names))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" {
			nameSet[n] = true
		}
	}
	var regexps []*regexp.Regexp
	for _, raw := range pathRegexes {
		if re, err := regexp.Compile(raw); err == nil {
			regexps = append(regexps, re)
		}
	}

	childrenByPPID := make(map[uint32][]ProcessEntry, len(procs))
	var roots []ProcessEntry
	for _, p := range procs {
		childrenByPPID[p.PPID] = append(childrenByPPID[p.PPID], p)
		matched := nameSet[strings.ToLower(p.Name)]
		if !matched && p.Path != "" {
			if nameSet[strings.ToLower(filepath.Base(p.Path))] {
				matched = true
			}
			for _, re := range regexps {
				if re.MatchString(p.Path) {
					matched = true
					break
				}
			}
		}
		if matched {
			roots = append(roots, p)
		}
	}

	seen := make(map[uint32]bool)
	var out []ProcessEntry
	queue := append([]ProcessEntry(nil), roots...)
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		if seen[curr.PID] {
			continue
		}
		seen[curr.PID] = true
		out = append(out, curr)
		for _, child := range childrenByPPID[curr.PID] {
			if !seen[child.PID] {
				queue = append(queue, child)
			}
		}
	}
	return out
}

func KillProcessTree(_, _ []string) (int, error) {
	return 0, nil
}
