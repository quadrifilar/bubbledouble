package watchdog

import "testing"

func TestFindMatchingTreesIncludesDescendants(t *testing.T) {
	procs := []ProcessEntry{
		{PID: 100, PPID: 4, Name: "explorer.exe", Path: `C:\Windows\explorer.exe`},
		{PID: 200, PPID: 100, Name: "Antigravity.exe", Path: `C:\Users\u\AppData\Local\Programs\Antigravity\Antigravity.exe`},
		{PID: 201, PPID: 200, Name: "Antigravity.exe", Path: `C:\Users\u\AppData\Local\Programs\Antigravity\Antigravity.exe`},
		{PID: 202, PPID: 201, Name: "node.exe", Path: `C:\Program Files\nodejs\node.exe`},
		{PID: 203, PPID: 202, Name: "git.exe", Path: `C:\Program Files\Git\cmd\git.exe`},
		{PID: 300, PPID: 100, Name: "chrome.exe", Path: `C:\Program Files\Google\Chrome\chrome.exe`},
	}

	got := FindMatchingTrees(procs, []string{"antigravity.exe"}, []string{`(?i)\\antigravity\\`})
	if len(got) != 4 {
		t.Fatalf("expected 4 processes in Antigravity tree (root + helper + node + git), got %d: %+v", len(got), got)
	}
	for _, p := range got {
		if p.PID == 100 || p.PID == 300 {
			t.Fatalf("unexpected non-Antigravity process matched: %+v", p)
		}
	}
}
