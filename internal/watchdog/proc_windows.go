//go:build windows

package watchdog

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProcessEntry represents a running Windows process with its resolved executable path.
type ProcessEntry struct {
	PID  uint32
	PPID uint32
	Name string
	Path string
}

// SnapshotProcesses lists all running Windows processes along with their parent PIDs and paths.
func SnapshotProcesses() ([]ProcessEntry, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, fmt.Errorf("Process32First: %w", err)
	}

	var result []ProcessEntry
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		path := queryProcessPath(entry.ProcessID)
		result = append(result, ProcessEntry{
			PID:  entry.ProcessID,
			PPID: entry.ParentProcessID,
			Name: name,
			Path: path,
		})
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return result, nil
}

func queryProcessPath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

// FindMatchingTrees returns all processes matching names or pathRegexes plus all of their descendants.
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
	byPID := make(map[uint32]ProcessEntry, len(procs))
	var roots []ProcessEntry

	for _, p := range procs {
		byPID[p.PID] = p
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

// KillProcessTree finds all processes matching names/pathRegexes and terminates them + descendants.
func KillProcessTree(names, pathRegexes []string) (int, error) {
	procs, err := SnapshotProcesses()
	if err != nil {
		return 0, err
	}
	targets := FindMatchingTrees(procs, names, pathRegexes)
	killed := 0
	for _, p := range targets {
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, p.PID)
		if err != nil {
			continue
		}
		if err := windows.TerminateProcess(h, 1); err == nil {
			killed++
		}
		_ = windows.CloseHandle(h)
	}
	return killed, nil
}
