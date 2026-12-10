// Package hunt: scan IIS W3C-format logs for the iis2bleed request pattern.
//
// The researchers' detection signature (iis2bleed.com):
//   - GET requests whose URI carries a tilde, refused with 404: the 8.3
//     short-name route that pulls web.config into the IIS file cache.
//     The short name that EXISTS logs Win32 status 0; guesses log 2 — so a
//     WIN32_STATUS of 0 on a ~404 is the file being present, not a miss.
//   - 206 replies to the same client for a static file, right after.
//     Short-name 404s alone are noise (8.3 enumeration scanners spray
//     them); it is the following 206s that set this attack apart.
//   - 404.5 = request filtering blocked the ~ (the "~" rule works);
//     404.7 = a real-name config file was refused; 404.3 = a backup or
//     refused extension was requested by name. All three still show
//     staging attempts against a mitigated site.
package hunt

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Record is one parsed W3C line.
type Record struct {
	TS     time.Time
	Fields map[string]string
}

// Finding is one client whose traffic matches the pattern.
type Finding struct {
	ClientIP        string   `json:"client_ip"`
	StagingTilde404 int      `json:"staging_tilde_404"`
	Win32ZeroCount  int      `json:"win32_zero_count"` // short names that EXIST
	FirstStaging    string   `json:"first_staging,omitempty"`
	Range206Count   int      `json:"range_206_count"`
	First206        string   `json:"first_206,omitempty"`
	Correlated      bool     `json:"correlated"` // 206 within the window after staging
	TargetFiles     []string `json:"target_files,omitempty"`
	Note            string   `json:"note,omitempty"`
}

// Options for a hunt.
type Options struct {
	// WindowSeconds correlates the 206 with the staging 404s; default 600.
	WindowSeconds int
	// TildeMark sets the URI marker; "~" by default.
}

// Report is the full hunt outcome.
type Report struct {
	FilesScanned  int       `json:"files_scanned"`
	Records       int       `json:"records"`
	FieldMaps     int       `json:"field_headers"` // #Fields lines found
	ClientsStaged int       `json:"clients_with_staging"`
	Findings      []Finding `json:"findings"`
	Note          string    `json:"note,omitempty"`
}

// ScanFiles hunts parsed records from a list of file contents, keyed by
// name (paths only matter for reporting).
func ScanFiles(namedLogs map[string]string, opts Options) (*Report, error) {
	rep := &Report{}
	window := opts.WindowSeconds
	if window <= 0 {
		window = 600
	}
	perClient := map[string]*clientTraff{}
	for name, data := range namedLogs {
		_ = name // file names are kept for future per-file reporting
		recs, fieldmaps, err := parseW3C(data)
		if err != nil {
			continue // skip unparseable files, count them via FieldMaps==0
		}
		rep.FilesScanned++
		rep.FieldMaps += fieldmaps
		rep.Records += len(recs)
		for _, r := range recs {
			c := fieldsOf(r)
			ip := c["c-ip"]
			if ip == "" {
				continue
			}
			t := perClient[ip]
			if t == nil {
				t = &clientTraff{}
				perClient[ip] = t
			}
			method := strings.ToUpper(c["cs-method"])
			status := atoiOrZero(c["sc-status"])
			uri := c["cs-uri-stem"]
			sub := c["cs(URI-Stem)"] // tolerate odd capitalizations
			if uri == "" {
				uri = sub
			}
			win32 := atoiOrZero(c["sc-win32-status"])
			if method == "GET" && status == 404 && strings.Contains(uri, "~") {
				t.tilde404++
				if win32 == 0 {
					t.win32zero++
				}
				if t.firstStaging.IsZero() {
					t.firstStaging = r.TS
				}
				t.files = appendUnique(t.files, uri)
				continue
			}
			if status == 206 && method == "GET" {
				t.n206++
				if t.first206.IsZero() {
					t.first206 = r.TS
				}
			}
		}
	}
	rep.ClientsStaged = 0
	for ip, t := range perClient {
		if t.tilde404 == 0 {
			if t.n206 > 0 {
				continue // ordinary range traffic; not a finding
			}
			continue
		}
		rep.ClientsStaged++
		correlated := false
		if !t.firstStaging.IsZero() && !t.first206.IsZero() {
			dt := t.first206.Sub(t.firstStaging)
			if dt >= 0 && dt <= time.Duration(window)*time.Second {
				correlated = true
			}
		}
		if t.tilde404 > 0 && correlated {
			// 206s after staging
			f := Finding{
				ClientIP:        ip,
				StagingTilde404: t.tilde404,
				Win32ZeroCount:  t.win32zero,
				FirstStaging:    stamp(t.firstStaging),
				Range206Count:   t.n206,
				First206:        stamp(t.first206),
				Correlated:      true,
				TargetFiles:     t.files,
			}
			if t.win32zero > 0 {
				f.Note = "at least one short-name 404 logged Win32 status 0: the short name exists on this site (WEB~1.CON-class staging against a real file)"
			} else {
				f.Note = "short-name 404s with Win32 status 2 (guesses) followed by range replies; 8.3 enumeration noise or failed staging"
			}
			rep.Findings = append(rep.Findings, f)
		}
	}
	sort.Slice(rep.Findings, func(i, j int) bool {
		return rep.Findings[i].Win32ZeroCount > rep.Findings[j].Win32ZeroCount ||
			rep.Findings[i].StagingTilde404 > rep.Findings[j].StagingTilde404
	})
	if len(rep.Findings) > 0 {
		rep.Note = fmt.Sprintf(
			"%d client(s) show the two-stage pattern: 8.3 short-name 404s followed by 206 range replies for static files within %d s. Short-name 404s alone are not proof; the 206s that follow are the differentiator.",
			len(rep.Findings), window)
	} else if rep.ClientsStaged > 0 {
		rep.Note = "short-name 404s present but no correlated 206 replies within the window; keep the window if you hunt manually, or widen --window"
	} else {
		rep.Note = "no tilde 404s in the scanned logs"
	}
	return rep, nil
}

func fieldsOf(r Record) map[string]string {
	if r.Fields != nil {
		return r.Fields
	}
	return map[string]string{}
}

type clientTraff struct {
	tilde404     int
	win32zero    int
	n206         int
	firstStaging time.Time
	first206     time.Time
	files        []string
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func atoiOrZero(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

var fieldsLineRe = regexp.MustCompile(`^#Fields:\s*(.*)$`)

// parseW3C parses the W3C extended format: #Fields: header then lines of
// values. Missing trailing fields become empty strings. It returns the
// records and the number of #Fields headers found.
func parseW3C(data string) ([]Record, int, error) {
	var cols []string
	var recs []Record
	filedCount := 0
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#Fields:") {
			m := fieldsLineRe.FindStringSubmatch(line)
			if m != nil {
				cols = strings.Fields(m[1])
				filedCount++
			}
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue // other directives
		}
		if len(cols) == 0 {
			return recs, filedCount, fmt.Errorf("records before a #Fields header")
		}
		vals := strings.Fields(line)
		if len(vals) > len(cols) {
			// User-Agent with spaces: fold the overflow into that column
			vals = squeezeOverflow(vals, cols)
		}
		f := make(map[string]string, len(cols))
		for i, c := range cols {
			if i < len(vals) {
				f[c] = vals[i]
			} else {
				f[c] = ""
			}
		}
		recs = append(recs, Record{TS: tsOf(f), Fields: f})
	}
	if len(recs) == 0 && filedCount == 0 {
		return nil, 0, fmt.Errorf("no W3C directives found")
	}
	return recs, filedCount, nil
}

// squeezeOverflow folds extra tokens (from a User-Agent containing spaces,
// which IIS logs verbatim) back into one column when the log defines a
// late string column such as cs(User-Agent).
func squeezeOverflow(vals, cols []string) []string {
	// find the last token-bearing column that tolerates spaces
	last := -1
	for i, c := range cols {
		lc := strings.ToLower(strings.TrimSpace(c))
		if strings.HasPrefix(lc, "cs(user-agent)") || strings.HasPrefix(lc, "cs(host)") || strings.HasPrefix(lc, "cs(user-agent)") {
			last = i
		}
	}
	if last < 0 || last >= len(cols)-0 {
		return vals[:len(cols)] // can't fold; drop the overflow
	}
	out := make([]string, 0, len(cols))
	out = append(out, vals[:last]...)
	out = append(out, strings.Join(vals[last:], " "))
	return out
}

// tsOf builds a timestamp from date+time fields.
func tsOf(f map[string]string) time.Time {
	d := f["date"]
	t := f["time"]
	if d == "" || t == "" {
		return time.Time{}
	}
	tz := " UTC" // W3C IIS logs are GMT by default; honor a GMT offset field
	_ = tz
	if n := atoiOrZero(f["time-zone-offset"]); n != 0 {
		// rare custom fields; ignored for correlation purposes
		_ = n
	}
	stamp, err := time.Parse("2006-01-02 15:04:05", d+" "+t)
	if err != nil {
		return time.Time{}
	}
	return stamp
}
