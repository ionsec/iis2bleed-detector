package hunt

import (
	"strings"
	"testing"
)

// A minimal IIS W3C log exercising the pattern (IIS default field order).
const log1 = `#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-12-09 00:00:00
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
2026-12-09 01:00:01 10.0.0.5 GET /assets/logo.png - 443 - 203.0.113.9 Mozilla/5.0 - 200 0 0 15
2026-12-09 01:00:02 10.0.0.5 GET /assets/logo.png - 443 - 203.0.113.9 Mozilla/5.0 - 200 0 0 15
2026-12-09 01:00:03 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 Mozilla/5.0 - 404 0 0 2
2026-12-09 01:00:04 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 Mozilla/5.0 - 404 0 0 2
2026-12-09 01:00:10 10.0.0.5 GET /assets/logo.png - 443 - 203.0.113.9 Mozilla/5.0 - 206 0 0 90
2026-12-09 01:02:00 10.0.0.5 GET /~noone/ - 443 - 198.51.100.7 dirbuster - 404 0 2 1
`

func TestCorrelatedFinding(t *testing.T) {
	rep, err := ScanFiles(map[string]string{"C:/logs/u_ex.log": log1}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("findings = %d", len(rep.Findings))
	}
	f := rep.Findings[0]
	if f.ClientIP != "203.0.113.9" {
		t.Fatalf("client = %s", f.ClientIP)
	}
	if f.StagingTilde404 != 2 || f.Win32ZeroCount != 2 {
		t.Fatalf("counts: tilde=%d win32zero=%d", f.StagingTilde404, f.Win32ZeroCount)
	}
	if !f.Correlated {
		t.Fatal("must correlate 206 within the window")
	}
	if f.Range206Count != 1 {
		t.Fatalf("206 count = %d", f.Range206Count)
	}
	if f.Note == "" {
		t.Fatal("note must distinguish win32 status 0 (short name exists) from 2 (guess)")
	}
}

func TestGuessOnlyIsNotAFinding(t *testing.T) {
	// 198.51.100.7: one tilde 404 (win32=2, i.e. guessed name, does not
	// exist) and no 206 — must NOT be a finding.
	rep, _ := ScanFiles(map[string]string{"l": log1}, Options{})
	for _, f := range rep.Findings {
		if f.ClientIP == "198.51.100.7" {
			t.Fatalf("guess-only client reported: %+v", f)
		}
	}
	if rep.ClientsStaged != 2 {
		t.Fatalf("clients staged = %d", rep.ClientsStaged)
	}
}

func TestWindowBoundary(t *testing.T) {
	logWide := strings.ReplaceAll(log1, "2026-12-09 01:00:10", "2026-12-09 01:11:00")
	rep, _ := ScanFiles(map[string]string{"l": logWide}, Options{WindowSeconds: 600})
	for _, f := range rep.Findings {
		if f.ClientIP == "203.0.113.9" && f.Correlated {
			t.Fatal("206 outside the window must not correlate")
		}
	}
	// with the window widened to 15 minutes it correlates again
	rep, _ = ScanFiles(map[string]string{"l": logWide}, Options{WindowSeconds: 900})
	correlated := false
	for _, f := range rep.Findings {
		if f.ClientIP == "203.0.113.9" && f.Correlated {
			correlated = true
		}
	}
	if !correlated {
		t.Fatal("within a 900 s window the 11-minute gap must correlate")
	}
}
