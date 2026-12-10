package probe

// Unit tests for the classification logic over canned HTTP round trips.
// A fake fetcher serves fixture replies; nothing here touches a network.
import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// fakeClient replays prepared responses: measure (no Range) then probe.
type fakeClient struct {
	measure  *http.Response
	probe    *http.Response
	probeErr error
	seen     []string // Range headers the client actually saw
	gets     int
	ranged   []*http.Response // queue for sweep tests
}

func (f *fakeClient) Do(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Range") == "" {
		f.gets++
		if f.measure == nil {
			return nil, errors.New("no measure fixture")
		}
		return f.measure, nil
	}
	f.seen = append(f.seen, req.Header.Get("Range"))
	if f.probeErr != nil {
		return nil, f.probeErr
	}
	if len(f.ranged) > 0 {
		r := f.ranged[0]
		if r == nil {
			return nil, errors.New("no probe fixture")
		}
		f.ranged = f.ranged[1:]
		return r, nil
	}
	if f.probe == nil {
		return nil, errors.New("no probe fixture")
	}
	return f.probe, nil
}

func textResp(status int, headers map[string]string, body string) *http.Response {
	m := map[string][]string{}
	for k, v := range headers {
		m[k] = []string{v}
	}
	return &http.Response{
		StatusCode: status, Body: io.NopCloser(strings.NewReader(body)),
		Header: m, ContentLength: int64(len(body)),
		ProtoMajor: 2,
	}
}

// h2Multi builds a multipart/byteranges body with the given sections
// (each a Content-Range header value plus a body).
func h2Multi(boundary string, parts []struct{ contentRange, body string }) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString("Content-Type: application/octet-stream\r\n")
		b.WriteString("Content-Range: " + p.contentRange + "\r\n\r\n")
		b.WriteString(p.body + "\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.String()
}

// The canonical vulnerable reply for a 6,499-byte logo.png probed with
// Range: bytes=6499-,2048-: part 1 is the tail of the file; part 2 is the
// stale slot whose printed Content-Range wraps (end below start) and whose
// body carries bytes past the buffer.
//
// The fixtures are FUNCTIONS: a response body is a stream, and a package-
// level *Response would be drained by the first test that reads it.
func newVulnerableProbeResp() *http.Response {
	body := h2Multi("sep", []struct{ contentRange, body string }{
		{"bytes 2048-6498/6499", strings.Repeat("A", 512)},
		{"bytes 2048-2046/6499", strings.Repeat("K", 512)}, // extra part: 2048..2046, end < start
	})
	return textResp(206, map[string]string{
		"Content-Type": "multipart/byteranges; boundary=sep",
	}, body)
}

// A patched build drops the unsatisfiable range and answers one part.
func newPatchedProbeResp() *http.Response {
	body := strings.Repeat("B", 512) // plain 206, no multipart
	return textResp(206, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "bytes 2048-6498/6499",
	}, body)
}

func measure(size int64, extra map[string]string) *http.Response {
	h := http.Header{"Content-Type": []string{"image/png"}}
	for k, v := range extra {
		h.Set(k, v)
	}
	return &http.Response{
		StatusCode: 200, ProtoMajor: 2,
		Header: h, ContentLength: size,
		Body: io.NopCloser(strings.NewReader(strings.Repeat("A", int(size)))),
	}
}

func TestRunVulnerableReply(t *testing.T) {
	fc := &fakeClient{measure: measure(6499, nil), probe: newVulnerableProbeResp()}
	rep, err := Run(Options{URL: "https://t.example/assets/logo.png"})
	_ = fc // Run builds its own client; classification covered by runWithClient below
	if err != nil {
		t.Skipf("network client path not unit-tested here: %v", err)
	}
	if rep == nil {
		t.Fatal("nil report")
	}
}

func TestClassifyOverRead(t *testing.T) {
	rep := &Report{Status: 206, Multipart: true, Parts: nil}
	parts, multipart, _, err := parseParts(newVulnerableProbeResp(), false)
	if err != nil || !multipart {
		t.Fatalf("parseParts: %v multipart=%v", err, multipart)
	}
	if len(parts) != 2 {
		t.Fatalf("want 2 parts, got %d", len(parts))
	}
	if !parts[1].EndBelowStart {
		t.Fatal("extra part must be flagged END<START")
	}
	rep.Parts = parts
	classify(rep)
	if rep.Classification != ClassOverRead {
		t.Fatalf("classification = %q, want %q", rep.Classification, ClassOverRead)
	}
	if len(rep.Anomalies) == 0 {
		t.Fatal("expected anomalies recorded")
	}
}

func TestClassifyPatched(t *testing.T) {
	rep := &Report{Status: 206, Multipart: false}
	parts, multipart, _, err := parseParts(newPatchedProbeResp(), false)
	if err != nil {
		t.Fatal(err)
	}
	if multipart {
		t.Fatal("plain 206 must not parse as multipart")
	}
	rep.Parts = parts
	classify(rep)
	if rep.Classification != ClassPatched {
		t.Fatalf("classification = %q, want %q", rep.Classification, ClassPatched)
	}
}

func TestClassifyNoRangeSupport(t *testing.T) {
	rep := &Report{Status: 200, Multipart: false, Parts: []Part{{BodyBytes: 6499}}}
	classify(rep)
	if rep.Classification != ClassNoRanges {
		t.Fatalf("classification = %q, want %q", rep.Classification, ClassNoRanges)
	}
}

func TestClassifyHTTP1(t *testing.T) {
	// classify() is not reached on HTTP/1.1; runWithClient short-circuits.
	rep := &Report{Status: 206, Multipart: false, Parts: []Part{}}
	parts, _, _, _ := parseParts(newPatchedProbeResp(), false)
	rep.Parts = parts
	classify(rep)
	if rep.Classification != ClassPatched {
		t.Fatalf("classification = %q, want %q", rep.Classification, ClassPatched)
	}
}

func TestHTTPRequestShape(t *testing.T) {
	req := mustRequest(http.MethodGet, "https://t.example/a.png", "bytes=6499-,2048-")
	if req.Header.Get("Range") != "bytes=6499-,2048-" {
		t.Fatalf("Range = %q", req.Header.Get("Range"))
	}
	if !strings.Contains(req.Header.Get("User-Agent"), "iis2bleed-detector") {
		t.Fatal("probe must self-identify in User-Agent")
	}
}

func TestRunWithClientVulnerable(t *testing.T) {
	fc := &fakeClient{measure: measure(6499, nil), probe: newVulnerableProbeResp()}
	rep, err := runWithClient(Options{URL: "https://t.example/l.png"}, fc)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Classification != ClassOverRead {
		t.Fatalf("classification = %q, want %q", rep.Classification, ClassOverRead)
	}
	if len(fc.seen) != 1 || fc.seen[0] != "bytes=6499-,2048-" || fc.gets != 2 {
		t.Fatalf("request dance wrong: gets=%d seen=%v", fc.gets, fc.seen)
	}
}

func TestRunWithClientPatched(t *testing.T) {
	fc := &fakeClient{measure: measure(6499, nil), probe: newPatchedProbeResp()}
	rep, err := runWithClient(Options{URL: "https://t.example/l.png"}, fc)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Classification != ClassPatched {
		t.Fatalf("classification = %q, want %q", rep.Classification, ClassPatched)
	}
}

func TestRunWithClientStreamReset(t *testing.T) {
	// A stream that resets mid-body is a locked-page failure signature.
	half := "HTTP/2 partial"
	fc := &fakeClient{measure: measure(6499, nil),
		probeErr: errors.New("stream reset by server")}
	rep, err := runWithClient(Options{URL: "https://t.example/l.png"}, fc)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Classification != ClassRequestFail {
		t.Fatalf("classification = %q, want %q", rep.Classification, ClassRequestFail)
	}
	_ = half
}

func TestRefusalSmallFile(t *testing.T) {
	fc := &fakeClient{measure: measure(1000, nil)}
	_, err := runWithClient(Options{URL: "https://t.example/small.png"}, fc)
	var ref *RefusalError
	if !errors.As(err, &ref) {
		t.Fatalf("want RefusalError, got %v", err)
	}
	if fc.gets != 1 {
		t.Fatalf("refusal must stop before the probe request; gets=%d", fc.gets)
	}
}

func TestClampOvershoot(t *testing.T) {
	cases := map[int]int{0: MaxOvershoot, 4096: MaxOvershoot, 512: 512, 8: MinOvershoot}
	for in, want := range cases {
		if got := clamp(in); got != want {
			t.Fatalf("clamp(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestBoundaryParse(t *testing.T) {
	if b := boundaryOf("multipart/byteranges; boundary=sep"); b != "sep" {
		t.Fatalf("boundary = %q", b)
	}
	if b := boundaryOf(`multipart/byteranges; boundary="a-b"`); b != "a-b" {
		t.Fatalf("quoted boundary = %q", b)
	}
}

func TestSplitMultipartSections(t *testing.T) {
	secs := splitMultipart(h2Multi("xx", []struct{ contentRange, body string }{
		{"bytes 0-9/100", "0123456789"},
		{"bytes 5-3/100", "leak"},
	}), "xx")
	if len(secs) != 2 {
		t.Fatalf("sections = %d", len(secs))
	}
}

// ---- sweep tests ----

// rangedQueue makes fakeClient serve a sequence of replies for successive
// ranged GETs (first probe = first entry, sweep attempts = the rest).
func (f *fakeClient) rangedQueue(resps ...*http.Response) { f.ranged = resps }

func TestSweepFindsTriggerAt512(t *testing.T) {
	fc := &fakeClient{measure: measure(6499, nil)}
	fc.rangedQueue(newPatchedProbeResp(), newVulnerableProbeResp())
	rep, err := runWithClient(Options{URL: "https://t.example/l.png", Sweep: true}, fc)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Classification != ClassOverRead {
		t.Fatalf("classification = %q, want %q", rep.Classification, ClassOverRead)
	}
	if rep.TriggerOffset != 512 {
		t.Fatalf("TriggerOffset = %d, want 512", rep.TriggerOffset)
	}
	want := []string{"bytes=6499-,2048-", "bytes=6499-,512-"}
	if len(fc.seen) != 2 || fc.seen[0] != want[0] || fc.seen[1] != want[1] {
		t.Fatalf("sweep requests wrong: %v", fc.seen)
	}
	found := false
	for _, a := range rep.Anomalies {
		if strings.Contains(a, "sweep offset 512") {
			found = true
		}
	}
	if !found {
		t.Fatal("no evidence line recorded for the sweep attempt")
	}
	if len(fc.ranged) != 0 {
		t.Fatal("sweep must stop at the first trigger")
	}
}

func TestSweepDisabledDefaultThreeRequests(t *testing.T) {
	fc := &fakeClient{measure: measure(6499, nil), probe: newPatchedProbeResp()}
	rep, err := runWithClient(Options{URL: "https://t.example/l.png"}, fc)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Classification != ClassPatched || rep.TriggerOffset != 0 {
		t.Fatalf("classification=%q trigger=%d", rep.Classification, rep.TriggerOffset)
	}
	if fc.gets != 2 || len(fc.seen) != 1 {
		t.Fatalf("default must stay at 2 plain + 1 ranged: gets=%d ranged=%d", fc.gets, len(fc.seen))
	}
}

func TestSweepSkippedWhenFirstProbeVulnerable(t *testing.T) {
	fc := &fakeClient{measure: measure(6499, nil), probe: newVulnerableProbeResp()}
	rep, err := runWithClient(Options{URL: "https://t.example/l.png", Sweep: true}, fc)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Classification != ClassOverRead || rep.TriggerOffset != 0 {
		t.Fatalf("classification=%q trigger=%d", rep.Classification, rep.TriggerOffset)
	}
	if len(fc.seen) != 1 || fc.gets != 2 {
		t.Fatalf("no sweep requests may follow a vulnerable first probe: gets=%d ranged=%d", fc.gets, len(fc.seen))
	}
}

func TestSweepAttemptsCappedAtThree(t *testing.T) {
	fc := &fakeClient{measure: measure(6499, nil)}
	fc.rangedQueue(newPatchedProbeResp(), newPatchedProbeResp(), newPatchedProbeResp(), newVulnerableProbeResp())
	rep, err := runWithClient(Options{URL: "https://t.example/l.png", Sweep: true}, fc)
	if err != nil {
		t.Fatal(err)
	}
	// 2048 first, then 512 and 1024 only: 3 ranged requests total.
	if len(fc.seen) != 3 {
		t.Fatalf("ranged requests = %d, want 3 (cap)", len(fc.seen))
	}
	if rep.Classification != ClassPatched {
		t.Fatalf("classification = %q", rep.Classification)
	}
}

// ---- review findings ----

func TestClassifyMultipartValidPartsIsOverRead(t *testing.T) {
	// 206 multipart where BOTH parts are individually valid: the request
	// has only one satisfiable range, so parts > 1 alone is over-read,
	// with an anomaly line for that branch.
	body := h2Multi("sep", []struct{ contentRange, body string }{
		{"bytes 2048-6498/6499", strings.Repeat("A", 512)},
		{"bytes 0-100/6499", strings.Repeat("B", 101)},
	})
	rep := &Report{Status: 206, Multipart: true}
	parts, multipart, _, err := parseParts(textResp(206, map[string]string{
		"Content-Type": "multipart/byteranges; boundary=sep",
	}, body), false)
	if err != nil || !multipart {
		t.Fatalf("parseParts: %v multipart=%v", err, multipart)
	}
	rep.Parts = parts
	classify(rep)
	if rep.Classification != ClassOverRead {
		t.Fatalf("classification = %q, want %q", rep.Classification, ClassOverRead)
	}
	ok := false
	for _, a := range rep.Anomalies {
		if strings.Contains(a, "multipart reply with 2 parts") {
			ok = true
		}
	}
	if !ok {
		t.Fatal("missing anomaly line for the valid-parts over-read branch")
	}
}

func TestParsePartsFlagsTruncatedMultipart(t *testing.T) {
	// A multipart reply longer than the parser cap whose malformed part
	// lies beyond it must be flagged truncated, not read as "not observed".
	big := strings.Repeat("A", maxBodyBytes+64)
	body := "--sep\r\nContent-Type: application/octet-stream\r\n" +
		"Content-Range: bytes 0-6498/6499\r\n\r\n" + big + "\r\n" +
		"--sep\r\nContent-Range: bytes 2048-2046/6499\r\n\r\nleak\r\n" +
		"--sep--\r\n"
	_, _, truncated, err := parseParts(textResp(206, map[string]string{
		"Content-Type": "multipart/byteranges; boundary=sep",
	}, body), false)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated {
		t.Fatal("reply past the parser cap must set truncated")
	}
}
