// iis2bleed-detector: AGPL-3.0 detector for CVE-2026-145705
// (iis2bleed: stale http.sys range count over HTTP/2 and HTTP/3).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/ionsec/iis2bleed-detector/internal/brand"
	"github.com/ionsec/iis2bleed-detector/internal/host"
	"github.com/ionsec/iis2bleed-detector/internal/hunt"
	"github.com/ionsec/iis2bleed-detector/internal/probe"
)

const versionConst = brand.Version

const usageText = `iis2bleed-detector ` + versionConst + ` - detector for CVE-2026-145705 (iis2bleed)

Usage: iis2bleed-detector <mode> [args] [flags]

Modes:
  probe    network validation: one HTTP/2 two-range request, verdict on the reply
  host     local Windows posture: build/KB, http.sys transports, web.config route
  hunt     scan IIS W3C logs for the short-name staging + range-reply pattern
  version  print version

Global flags:
  --format text|json   output format (default text)
  --out <file>         write output to file instead of stdout
  --verbose            verbose output
  --quiet              errors only
  --accept-eula        accept the open-source license terms non-interactively
  --show-eula          print the full license/acceptance text and exit

probe flags:
  --url <https://host/static-file>   required; a static file of the site (>= 4096 bytes)
  --overshoot N                      bytes past the file; 256..2048, default 2048
  --timeout-sec N                    default 20
  --insecure-tls                     skip certificate verification (default true)
  --show-leak                        include the extra part's body (authorized use only)
  --sweep                            after the first probe, retry N=512 then 1024 with the
                                     same request shape; stops at the first over-read and
                                     records the triggering offset (<= 3 extra requests)

host flags:
  --extra-root <dir>   additional site roots (repeatable); appcmd roots are automatic

hunt flags:
  --log <file>         IIS W3C log file (u_ex*.log) (required, repeatable)
  --window-sec N       correlate 206 with staging 404s within N seconds (default 600)

Safety rails: probe refuses target files under 4096 bytes (the small-part
kernel copy path can bugcheck the host) and caps --overshoot at 2048.
HTTP/1.1 is not affected, so the probe needs an endpoint that negotiates
HTTP/2 over TLS.

Exit codes: 0 = no over-read / no exposures; 1 = over-read observed, or
exposure findings on host, or correlated hunt findings; 2 = invocation error.
`

type globalCfg struct {
	format     string
	out        string
	verbose    bool
	quiet      bool
	acceptEULA bool
	showEULA   bool
}

func main() {
	var g globalCfg
	argv := stripGlobals(&g, os.Args[1:])
	if len(argv) == 0 || argv[0] == "--help" || argv[0] == "-h" || argv[0] == "help" {
		fmt.Print(usageText)
		if len(argv) == 0 {
			os.Exit(2)
		}
		os.Exit(0)
	}
	mode := argv[0]
	rest := argv[1:]

	if g.showEULA {
		fmt.Print(brand.EULAText())
		os.Exit(0)
	}
	if mode == "version" {
		fmt.Print(brand.Lockup())
		if ok, err := brand.Accepted(); err == nil && ok {
			fmt.Println("license: AGPL-3.0 accepted (EULA v" + brand.EULAVersion + ")")
		} else {
			fmt.Println("license: acceptance pending — first run will ask; read with --show-eula")
		}
		os.Exit(0)
	}
	switch mode {
	case "probe", "host", "hunt":
		interactive := false
		if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			interactive = true
		}
		if err := brand.Ensure(brand.GateOpts{AcceptFlag: g.acceptEULA, Interactive: interactive,
			Stdin: os.Stdin, Stderr: os.Stderr}); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
	}

	out, code, err := runMode(mode, rest, g)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	if err := writeOut(g.out, out); err != nil {
		fmt.Fprintln(os.Stderr, "error writing output:", err)
		os.Exit(2)
	}
	if !g.quiet {
		fmt.Print(out)
		if g.out != "" {
			fmt.Fprintln(os.Stderr, "wrote", g.out)
		}
	}
	os.Exit(code)
}

// stripGlobals consumes global flags from anywhere in argv.
func stripGlobals(g *globalCfg, args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--format" || a == "--out":
			if i+1 < len(args) {
				applyGlobal(g, a, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--format="):
			applyGlobal(g, "--format", a[len("--format="):])
		case strings.HasPrefix(a, "--out="):
			applyGlobal(g, "--out", a[len("--out="):])
		case a == "--verbose" || strings.HasPrefix(a, "--verbose="):
			if a == "--verbose" || strings.HasSuffix(a, "=true") {
				g.verbose = true
			}
		case a == "--quiet" || strings.HasPrefix(a, "--quiet="):
			if a == "--quiet" || strings.HasSuffix(a, "=true") {
				g.quiet = true
			}
		case a == "--accept-eula" || strings.HasPrefix(a, "--accept-eula="):
			if a == "--accept-eula" || strings.HasSuffix(a, "=true") {
				g.acceptEULA = true
			}
		case a == "--show-eula" || strings.HasPrefix(a, "--show-eula="):
			if a == "--show-eula" || strings.HasSuffix(a, "=true") {
				g.showEULA = true
			}
		default:
			out = append(out, a)
		}
	}
	return out
}

func applyGlobal(g *globalCfg, name, val string) {
	switch name {
	case "--format":
		g.format = strings.ToLower(val)
	case "--out":
		g.out = val
	}
}

func writeOut(path, data string) error {
	if path == "" {
		return nil
	}
	return os.WriteFile(path, []byte(data), 0o644) //nolint:gosec // user-chosen output path
}

// runMode dispatches a mode; returns (output, exitCode, err).
func runMode(mode string, args []string, g globalCfg) (string, int, error) {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	switch mode {
	case "probe":
		target := fs.String("url", "", "target static file URL")
		overshoot := fs.Int("overshoot", probe.MaxOvershoot, "bytes past the file (256..2048)")
		timeout := fs.Int("timeout-sec", 20, "timeout seconds")
		insecure := fs.Bool("insecure-tls", true, "skip TLS verification")
		showLeak := fs.Bool("show-leak", false, "include the extra part's body")
		sweep := fs.Bool("sweep", false, "retry 512/1024 offsets after the first probe")
		if err := fs.Parse(args); err != nil {
			return "", 2, err
		}
		if *target == "" {
			return "", 2, errors.New("probe mode requires --url https://host/static-file")
		}
		rep, err := probe.Run(probe.Options{
			URL: *target, Overshoot: *overshoot, TimeoutSec: *timeout,
			InsecureTLS: *insecure, ShowLeak: *showLeak, Sweep: *sweep,
		})
		if err != nil {
			var ref *probe.RefusalError
			if errors.As(err, &ref) {
				return "", 2, err // refusal: invocation error, nothing was sent
			}
			return "", 2, err
		}
		return render(g.format, rep, renderProbe), exitProbe(rep), nil
	case "host":
		if runtime.GOOS != "windows" {
			return "", 2, errors.New("host mode reads local Windows state; run it on the Windows server itself")
		}
		var extras multiFlag
		fs.Var(&extras, "extra-root", "site root to check (repeatable)")
		if err := fs.Parse(args); err != nil {
			return "", 2, err
		}
		rep, err := host.Run(host.Options{ExtraRoots: extras})
		if err != nil {
			return "", 2, err
		}
		return render(g.format, rep, renderHost), exitHost(rep), nil
	case "hunt":
		var logs multiFlag
		fs.Var(&logs, "log", "IIS W3C log file (repeatable)")
		window := fs.Int("window-sec", 600, "correlation window seconds")
		if err := fs.Parse(args); err != nil {
			return "", 2, err
		}
		if len(logs) == 0 {
			return "", 2, errors.New("hunt mode requires --log <file> (repeatable)")
		}
		named := map[string]string{}
		for _, p := range logs {
			data, err := os.ReadFile(p) //nolint:gosec // user-chosen read path
			if err != nil {
				return "", 2, fmt.Errorf("read %s: %w", p, err)
			}
			named[p] = string(data)
		}
		rep, err := hunt.ScanFiles(named, hunt.Options{WindowSeconds: *window})
		if err != nil {
			return "", 2, err
		}
		return render(g.format, rep, renderHunt), exitHunt(rep), nil
	default:
		return usageText, 2, fmt.Errorf("unknown mode %q", mode)
	}
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// exit codes
func exitProbe(rep *probe.Report) int {
	if rep.Classification == probe.ClassOverRead {
		return 1
	}
	return 0
}
func exitHost(rep *host.Report) int {
	switch rep.Exposure.Tier {
	case host.TierRCE, host.TierConfigLeak, host.TierCachedLeak:
		return 1
	}
	return 0
}
func exitHunt(rep *hunt.Report) int {
	if len(rep.Findings) > 0 {
		return 1
	}
	return 0
}

// render dispatches the formats. Exit codes are the caller's job.
func render(format string, rep any, textify func(any) string) string {
	if format == "json" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return fmt.Sprintf("{\"error\": %q}\n", err.Error())
		}
		return string(b) + "\n"
	}
	return brand.HeaderLine() + "\n" + textify(rep)
}

func renderProbe(v any) string {
	rep := v.(*probe.Report)
	var b strings.Builder
	verdict := mapVerdict(rep.Classification)
	fmt.Fprintf(&b, "TARGET      %s\n", rep.Target)
	fmt.Fprintf(&b, "NEGOTIATED  %s\n", rep.Negotiated)
	fmt.Fprintf(&b, "FILE        %d bytes\n", rep.FileBytes)
	fmt.Fprintf(&b, "RANGE       %s\n", rep.RangeHeader)
	fmt.Fprintf(&b, "STATUS      %d (%s)\n", rep.Status, rep.ContentType)
	fmt.Fprintf(&b, "MULTIPART   %v\n", rep.Multipart)
	if rep.TriggerOffset != 0 {
		fmt.Fprintf(&b, "TRIGGER     N=%d (sweep)\n", rep.TriggerOffset)
	}
	for i, p := range rep.Parts {
		fmt.Fprintf(&b, "PART %d      %s\n", i+1, p.Summary())
	}
	for _, a := range rep.Anomalies {
		fmt.Fprintf(&b, "ANOMALY     %s\n", a)
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(&b, "WARNING     %s\n", w)
	}
	fmt.Fprintf(&b, "VERDICT     %s\n", verdict)
	if rep.Note != "" {
		fmt.Fprintf(&b, "NOTE        %s\n", rep.Note)
	}
	if rep.TruncatedStream {
		fmt.Fprintln(&b, "NOTE        stream reset mid-body (locked-page failure on uncommitted memory resets HTTP/2 streams); the reply shape above still classifies")
	}
	return b.String()
}

func mapVerdict(class string) string {
	switch class {
	case probe.ClassOverRead:
		return "VULNERABLE — CVE-2026-145705 over-read observed"
	case probe.ClassPatched:
		return "NO OVER-READ — reply is consistent with a fixed build"
	case probe.ClassHTTP1:
		return "INCONCLUSIVE — HTTP/1.1 negotiated (path unaffected by this bug; retry over HTTP/2)"
	case probe.ClassNoRanges:
		return "INCONCLUSIVE — no range processing observed"
	default:
		return "INCONCLUSIVE — " + class
	}
}

func renderHost(v any) string {
	rep := v.(*host.Report)
	var b strings.Builder
	fmt.Fprintf(&b, "OS          %s (build %d UBR %d)\n", rep.OS.ProductName, rep.OS.Build, rep.OS.UBR)
	fmt.Fprintf(&b, "FAMILY      %s — December 2026 update %s, fixed UBR %d\n", rep.Family, rep.FamilyKB, rep.FamilyFixedUBR)
	if rep.KBSeen != nil {
		fmt.Fprintf(&b, "KB SEEN     %v\n", *rep.KBSeen)
	}
	fmt.Fprintf(&b, "PATCH       %s\n", rep.PatchStatus)
	fmt.Fprintf(&b, "HTTP.SYS    %s\n", transportLine(rep.HTTPSys))
	for _, s := range rep.Sites {
		fmt.Fprintf(&b, "SITE        %s\n", s.Root)
		if s.Error != "" {
			fmt.Fprintf(&b, "  ERROR     %s\n", s.Error)
			continue
		}
		fmt.Fprintf(&b, "  SHORTNAME %s  machineKey=%v  runAllManaged=%v  denyTilde=%v\n",
			naOr(s.ShortName), boolOrNil(s.MachineKeyExplicit), boolOrNil(s.RunAllManagedTrue), boolOrNil(s.DenyTildeRule))
		if s.Role != "" {
			fmt.Fprintf(&b, "  ROLE      %s (explicit machine keys written by installers are common here)\n", s.Role)
		}
	}
	fmt.Fprintf(&b, "EXPOSURE    %s\n", rep.Exposure.Tier)
	for _, r := range rep.Exposure.Reasons {
		fmt.Fprintf(&b, "  - %s\n", r)
	}
	return b.String()
}

func transportLine(h host.HTTPSysTransports) string {
	parts := []string{
		"EnableHttp2Tls=" + triVal(h.EnableHTTP2TLS),
		"EnableHttp2Cleartext=" + triVal(h.EnableHTTP2Cleartext),
		"EnableHttp3=" + triVal(h.EnableHTTP3),
		"nil = key absent, default applies",
	}
	return strings.Join(parts, "  ")
}

func triVal(v *int) string {
	if v == nil {
		return "nil"
	}
	return fmt.Sprintf("%d", *v)
}

func naOr(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func boolOrNil(b *bool) string {
	if b == nil {
		return "n/a"
	}
	if *b {
		return "true"
	}
	return "false"
}

func renderHunt(v any) string {
	rep := v.(*hunt.Report)
	var b strings.Builder
	fmt.Fprintf(&b, "LOGS        %d files, %d records, %d #Fields headers\n", rep.FilesScanned, rep.Records, rep.FieldMaps)
	if len(rep.Findings) == 0 {
		fmt.Fprintln(&b, "FINDINGS    none")
	} else {
		for _, f := range rep.Findings {
			cor := "uncorrelated"
			if f.Correlated {
				cor = "CORRELATED"
			}
			fmt.Fprintf(&b, "FINDING     %s — %s (%d tilde 404s, %d with Win32 status 0; %d range replies)\n",
				f.ClientIP, cor, f.StagingTilde404, f.Win32ZeroCount, f.Range206Count)
			if f.Note != "" {
				fmt.Fprintf(&b, "            %s\n", f.Note)
			}
		}
	}
	if rep.Note != "" {
		fmt.Fprintf(&b, "NOTE        %s\n", rep.Note)
	}
	return b.String()
}
