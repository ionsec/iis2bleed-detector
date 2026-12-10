package host

// host mode runs on the Windows server itself, as an administrator, and is
// strictly read-only: registry reads (reg query), the IIS vdir list
// (appcmd), a short-name listing (cmd /c dir /x) and file reads of the
// site web.config files. Nothing writes, nothing sends.
//
// Every command goes through an injectable Runner so the classification
// logic is testable anywhere Go compiles; only the default Runner touches
// exec.
import (
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// Options for host mode.
type Options struct {
	// ExtraRoots adds site roots to check in addition to the appcmd list
	// (repeat --extra-root on the CLI).
	ExtraRoots []string
}

// Runner executes a read-only command and returns its stdout.
type Runner interface {
	Run(name string, args ...string) (string, error)
}

type execRunner struct{}

func (execRunner) Run(name string, args ...string) (string, error) {
	// The allowlist below is the read-only guarantee; refuse anything else.
	switch name {
	case "reg", "wmic", "appcmd", "wevtutil":
	case "cmd":
		// cmd is only ever invoked as `cmd /c dir /x <path>` or `cmd /c type <path>`
		if len(args) < 2 || args[0] != "/c" {
			return "", errors.New("cmd invoked without /c; refused")
		}
		switch args[1] {
		case "dir", "type", "exit":
		default:
			return "", errors.New("cmd subcommand refused; only dir and type are allowed")
		}
	default:
		return "", fmt.Errorf("command %q is outside the read-only allowlist", name)
	}
	cmd := exec.Command(name, args...)
	out, err := cmd.Output() //nolint:gosec // name and args come from the fixed call sites below
	if err != nil {
		return string(out), err
	}
	return string(out), nil
}

// NewRunner returns the default (exec-based) runner.
func NewRunner() Runner { return execRunner{} }

// Run is the entry point. It errors on non-Windows hosts (the checks read
// registry and appcmd).
func Run(opts Options) (*Report, error) {
	return runWith(runtime.GOOS, opts, NewRunner())
}

func runWith(goos string, opts Options, r Runner) (*Report, error) {
	if goos != "windows" {
		return nil, errors.New("host mode reads local Windows state (registry, appcmd, dir /x); run it on the Windows server itself, from an elevated shell")
	}
	rep := &Report{}

	osi, osErr := readOSInfo(r)
	rep.OSErr = errString(osErr)
	rep.OS = osi

	hp, hpErr := readHTTPParams(r)
	rep.HTTPSysErr = errString(hpErr)
	rep.HTTPSys = hp

	sites, siteErr := collectSites(r, opts.ExtraRoots)
	rep.SitesErr = errString(siteErr)
	rep.Sites = sites

	if osErr != nil {
		rep.Exposure = Exposure{Tier: "unknown", Reasons: []string{"OS posture unread: " + rep.OSErr}}
		return rep, nil
	}
	fam, status := classifyBuild(osi)
	rep.Family = fam.Name
	rep.FamilyKB = fam.KB
	rep.FamilyFixedUBR = fam.FixedUBR
	rep.PatchStatus = status
	if kbHere, asked := kbExpected(fam, osi); asked {
		rep.KBSeen = boolPtr(kbHere)
	}
	rep.Exposure = computeExposure(osi, fam, status, hp, sites)
	return rep, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func boolPtr(b bool) *bool { return &b }

// ---------- registry + command reads ----------

func readOSInfo(r Runner) (OSInfo, error) {
	const ntKey = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	out, err := r.Run("reg", "query", ntKey)
	if err != nil && strings.TrimSpace(out) == "" {
		return OSInfo{}, fmt.Errorf("registry read failed for CurrentVersion: %w", err)
	}
	osi := OSInfo{
		ProductName:    regValue(out, "ProductName"),
		DisplayVersion: regValue(out, "DisplayVersion"),
	}
	if b := regValue(out, "CurrentBuildNumber"); b != "" {
		osi.Build, _ = strconv.Atoi(strings.TrimSpace(b))
	}
	if u := regDWORD(out, "UBR"); u >= 0 {
		osi.UBR = u
	}
	// KB list (corroboration only). wmic is deprecated but present on every
	// build the advisory covers; failure is non-fatal.
	if kbOut, err := r.Run("wmic", "qfe", "get", "HotFixID"); err == nil {
		osi.KbInstalled = parseKBs(kbOut)
	}
	return osi, nil
}

// regValue extracts a REG_SZ value from reg query output. The value may
// contain spaces ("Windows Server 2022 Standard"), so everything after the
// type token is the value. (?m): reg query output has one value per line
// and $ must bind per line, not to the end of the blob.
func regValue(queryOut, name string) string {
	re := regexp.MustCompile(`(?m)` + regexp.QuoteMeta(name) + `\s+(?:REG_SZ|REG_EXPAND_SZ)\s+(\S.*)$`)
	m := re.FindStringSubmatch(queryOut)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

// regDWORD extracts a REG_DWORD as its integer value; absent -> -1.
func regDWORD(queryOut, name string) int {
	re := regexp.MustCompile(`(?m)` + regexp.QuoteMeta(name) + `\s+REG_DWORD\s+0x([0-9a-fA-F]+)`)
	m := re.FindStringSubmatch(queryOut)
	if m == nil {
		return -1
	}
	v, err := strconv.ParseInt(m[1], 16, 64)
	if err != nil {
		return -1
	}
	return int(v)
}

func parseKBs(out string) []string {
	var kbs []string
	for _, f := range strings.Fields(out) {
		if strings.HasPrefix(strings.ToUpper(f), "KB") {
			kbs = append(kbs, f)
		}
	}
	return kbs
}

// HTTPSysTransports carries the http.sys registry transport switches. A nil
// value means the key is absent -> the Windows default applies (HTTP/2 over
// TLS is enabled by default; HTTP/3 defaults vary by release, and a missing
// Alt-Svc header does not prove it is off).
type HTTPSysTransports struct {
	EnableHTTP2TLS       *int `json:"enable_http2_tls"`
	EnableHTTP2Cleartext *int `json:"enable_http2_cleartext"`
	EnableHTTP3          *int `json:"enable_http3"`
}

func readHTTPParams(r Runner) (HTTPSysTransports, error) {
	const params = `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`
	out, err := r.Run("reg", "query", params)
	t := HTTPSysTransports{}
	if err != nil && strings.TrimSpace(out) == "" {
		// The key is often absent entirely -> all defaults.
		return t, nil
	}
	t.EnableHTTP2TLS = readIntOrNil(regDWORD(out, "EnableHttp2Tls"))
	t.EnableHTTP2Cleartext = readIntOrNil(regDWORD(out, "EnableHttp2Cleartext"))
	t.EnableHTTP3 = readIntOrNil(regDWORD(out, "EnableHttp3"))
	return t, nil
}

func readIntOrNil(v int) *int {
	if v < 0 {
		return nil
	}
	return &v
}

// Site is one web.config-bearing site root and everything the bug needs.
type Site struct {
	Root                 string `json:"root"`
	WebConfigFound       bool   `json:"web_config_found"`
	ShortName            string `json:"short_name,omitempty"` // e.g. WEB~1.CON
	MachineKeyExplicit   *bool  `json:"machine_key_explicit"` // nil = file absent
	RunAllManagedTrue    *bool  `json:"run_all_managed_true"` // nil = file absent
	DenyTildeRule        *bool  `json:"deny_tilde"`           // denyUrlSequences carries the ~ rule
	SplitConfigShortName string `json:"split_config_short_name,omitempty"`
	Role                 string `json:"role_hint,omitempty"`
	Error                string `json:"error,omitempty"`
}

// collectSites lists vdirs via appcmd (every site's physical root) and
// inspects each root's web.config.
func collectSites(r Runner, extra []string) ([]Site, error) {
	roots, err := appcmdRoots(r)
	if err != nil && len(extra) == 0 {
		return nil, err
	}
	seen := map[string]bool{}
	var sites []Site
	for _, root := range append(roots, extra...) {
		p := strings.TrimRight(root, `\`)
		if p == "" || seen[strings.ToLower(p)] {
			continue
		}
		seen[strings.ToLower(p)] = true
		sites = append(sites, inspectSite(r, p))
	}
	return sites, nil
}

// appcmdRoots lists physical paths of every vdir. `appcmd list vdir
// /text:physicalPath` prints one bare path per line.
func appcmdRoots(r Runner) ([]string, error) {
	out, err := r.Run(appcmdPath(), "list", "vdir", "/text:physicalPath")
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, fmt.Errorf("appcmd unavailable (%v); pass the site roots as --extra-root", err)
	}
	var roots []string
	for _, line := range strings.Split(out, "\n") {
		p := strings.TrimSpace(line)
		if p != "" && pathLike(p) {
			roots = append(roots, p)
		}
	}
	if len(roots) == 0 {
		return nil, errors.New("appcmd listed no vdirs (is IIS installed?)")
	}
	return roots, nil
}

// appcmdPath is the standard IIS 10 location.
func appcmdPath() string { return `C:\Windows\System32\inetsrv\appcmd.exe` }

var pathRe = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

func pathLike(p string) bool { return pathRe.MatchString(p) }

var (
	mkRe      = regexp.MustCompile(`(?i)<machineKey[\s/>]`)
	runAllRe  = regexp.MustCompile(`(?i)runAllManagedModulesForAllRequests\s*=\s*"true"`)
	denySeqRe = regexp.MustCompile(`(?i)<denyUrlSequences[\s\S]*?<add\s+sequence=["']~["']`)
	dnnRe     = regexp.MustCompile(`(?i)(DotNetNuke|DNN_?)`)
)

// inspectSite reads the web.config and asks dir /x for its 8.3 short name.
// Both operations are reads.
func inspectSite(r Runner, root string) Site {
	s := Site{Root: root}
	dirOut, dirErr := r.Run("cmd", "/c", "dir", "/x", root)
	if dirErr != nil && strings.TrimSpace(dirOut) == "" {
		s.Error = "site root not listable (" + errString(dirErr) + ")"
		return s
	}
	body, ferr := readFileViaRunner(r, "type", root+`\web.config`)
	if ferr != nil {
		s.Error = "web.config not readable (" + errString(ferr) + ")"
		return s
	}
	s.WebConfigFound = true
	s.MachineKeyExplicit = boolPtr(mkRe.MatchString(body))
	s.RunAllManagedTrue = boolPtr(runAllRe.MatchString(body))
	s.DenyTildeRule = boolPtr(denySeqRe.MatchString(body))
	if dnnRe.MatchString(body) {
		s.Role = "DNN"
	}
	s.ShortName = shortNameFor(dirOut, "web.config")
	// Split configuration files the researchers exploited by short name
	// (the configSource pattern).
	for _, name := range []string{"machineKey.config", "connectionStrings.config"} {
		if sn := shortNameFor(dirOut, name); sn != "" {
			s.SplitConfigShortName = sn
			break
		}
	}
	return s
}

// shortNameFor parses `dir /x <dir>` output and returns the 8.3 name for a
// long filename. Lines look like:
//
//	12/08/2026  10:00 AM             6,499 WEB~1.CON      web.config
var shortNameRe = regexp.MustCompile(`^\s*\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}\s+[AP]M\s+[\d.,]+\s+(\S+)\s+(.+)$`)

func shortNameFor(dirOut, long string) string {
	for _, line := range strings.Split(dirOut, "\n") {
		m := shortNameRe.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(m[2]), long) {
			return m[1]
		}
	}
	return ""
}

// readFileViaRunner shells `type` so file reads go through the injectable
// Runner too (tests stub it).
func readFileViaRunner(r Runner, verb, path string) (string, error) {
	out, err := r.Run("cmd", "/c", verb, path)
	if strings.TrimSpace(out) == "" && err != nil {
		return "", err
	}
	return out, nil
}

// ---------- classification ----------

// Exposure tiers, worst first.
const (
	TierRCE        = "machinekey-rce-route"
	TierConfigLeak = "webconfig-leak"
	TierCachedLeak = "cached-files-leak"
	TierPatched    = "patched"
	TierMitigated  = "http2-disabled"
)

type Exposure struct {
	Tier    string   `json:"tier"`
	Reasons []string `json:"reasons"`
}

// transportOn answers: can this http.sys still build range replies over
// HTTP/2? IIS sites speak h2 over TLS, so EnableHttp2Tls decides; h2
// cleartext stays reportable.
func transportOn(hp HTTPSysTransports) (bool, string) {
	v := hp.EnableHTTP2TLS
	switch {
	case v != nil && *v == 0:
		if hp.EnableHTTP2Cleartext != nil && *hp.EnableHTTP2Cleartext != 0 {
			return true, "EnableHttp2Tls=0 but EnableHttp2Cleartext is on (HTTP/2 cleartext)"
		}
		return false, "EnableHttp2Tls=0: http.sys declines HTTP/2"
	case v == nil:
		return true, "EnableHttp2Tls absent: HTTP/2 over TLS follows the default (enabled on builds this CVE covers)"
	default:
		return true, "EnableHttp2Tls=1"
	}
}

func computeExposure(osi OSInfo, fam Family, patchStatus string, hp HTTPSysTransports, sites []Site) Exposure {
	rt, why := transportOn(hp)
	var rce, leak []Site
	for _, s := range sites {
		if !s.WebConfigFound || s.MachineKeyExplicit == nil {
			continue
		}
		shortOK := s.ShortName != "" || s.SplitConfigShortName != ""
		if !shortOK || (s.RunAllManagedTrue != nil && *s.RunAllManagedTrue) {
			continue
		}
		if *s.MachineKeyExplicit {
			rce = append(rce, s)
		} else {
			leak = append(leak, s)
		}
	}
	var reasons []string
	switch patchStatus {
	case StatusVulnerable, StatusUnlisted:
		if patchStatus == StatusVulnerable {
			reasons = append(reasons, fmt.Sprintf(
				"OS build %d UBR %d is below the December 2026 fix for %s (needs UBR >= %d, %s)",
				osi.Build, osi.UBR, fam.Name, fam.FixedUBR, fam.KB))
		} else {
			reasons = append(reasons, fmt.Sprintf(
				"build %d (%s): Microsoft lists no CVE-2026-145705 update for it and the researchers did not examine it; treat as unpatched unless you have other evidence",
				osi.Build, fam.Name))
		}
		if !rt {
			reasons = append(reasons, why)
			return Exposure{Tier: TierMitigated, Reasons: reasons}
		}
		reasons = append(reasons, why)
		if len(rce) > 0 {
			return Exposure{Tier: TierRCE, Reasons: append(reasons, siteReasons("the leak-to-code-execution route is open", rce, true)...)}
		}
		if len(leak) > 0 {
			return Exposure{Tier: TierConfigLeak, Reasons: append(reasons, siteReasons("web.config (connection strings) is reachable; no explicit machineKey, so no ViewState route", leak, false)...)}
		}
		reasons = append(reasons,
			"no site combines an 8.3 short name with runAllManagedModulesForAllRequests unset; the over-read still returns cached files (URL-authorized files, .aspx source through short names) and can crash the host")
		return Exposure{Tier: TierCachedLeak, Reasons: reasons}
	default:
		return Exposure{Tier: TierPatched, Reasons: append(reasons,
			fmt.Sprintf("December 2026 update present: UBR %d at or above %s's fixed build %d (KB %s)",
				osi.UBR, fam.Name, fam.FixedUBR, fam.KB))}
	}
}

func siteReasons(prefix string, sites []Site, machineKey bool) []string {
	var r []string
	for _, s := range sites {
		detail := fmt.Sprintf("site %s: web.config short name %s", s.Root, s.ShortName)
		if s.ShortName == "" {
			detail = fmt.Sprintf("site %s: split-config short name %s", s.Root, s.SplitConfigShortName)
		}
		if machineKey {
			detail += ", explicit machineKey present, runAllManagedModulesForAllRequests not true — " + prefix
		} else {
			detail += ", runAllManagedModulesForAllRequests not true — " + prefix
		}
		r = append(r, detail)
	}
	return r
}

// Report is the JSON/text output.
type Report struct {
	OS             OSInfo            `json:"os"`
	PatchStatus    string            `json:"patch_status"`
	Family         string            `json:"family"`
	FamilyKB       string            `json:"family_kb"`
	FamilyFixedUBR int               `json:"family_fixed_ubr"`
	KBSeen         *bool             `json:"kb_december_seen"`
	HTTPSys        HTTPSysTransports `json:"http_sys_transports"`
	Sites          []Site            `json:"sites"`
	Exposure       Exposure          `json:"exposure"`
	OSErr          string            `json:"os_error,omitempty"`
	HTTPSysErr     string            `json:"http_sys_error,omitempty"`
	SitesErr       string            `json:"sites_error,omitempty"`
}
