package host

// Classification tests run anywhere Go compiles: they feed canned registry
// and command output to the injected Runner and assert the verdicts.
import (
	"runtime"
	"strings"
	"testing"
)

// fakeRunner replays canned stdout per command signature.
type fakeRunner struct {
	out  map[string]string
	seen []string
}

func (f *fakeRunner) Run(name string, args ...string) (string, error) {
	f.seen = append(f.seen, name)
	switch {
	case strings.HasSuffix(name, "appcmd.exe") && len(args) >= 2 && args[0] == "list":
		return f.out["appcmd"], nil
	case name == "reg":
		key := args[len(args)-1]
		return f.out["reg "+key], nil
	case name == "wmic":
		return f.out["wmic"], nil
	case name == "cmd" && len(args) >= 3:
		// dir /x <root> | type <path>: keyed on the final path argument
		return f.out[args[len(args)-1]], nil
	}
	return "", nil // nothing recorded: read fails cleanly
}

func serverOS(build int, ubr int) OSInfo {
	return OSInfo{ProductName: "Windows Server 2022 Standard", DisplayVersion: "2022", Build: build, UBR: ubr}
}

func TestClassifyBuildServer2022(t *testing.T) {
	f, st := classifyBuild(serverOS(20348, 5866))
	if st != StatusVulnerable {
		t.Fatalf("20348.5866 → %s, want vulnerable", st)
	}
	if f.KB != "KB5133464" || f.FixedUBR != 6016 {
		t.Fatalf("family wrong: %+v", f)
	}
	if _, st := classifyBuild(serverOS(20348, 6016)); st != StatusPatched {
		t.Fatal("20348.6016 must be patched")
	}
}

func TestClassifyBuild26100Disambiguation(t *testing.T) {
	client := OSInfo{ProductName: "Windows 11 Pro", DisplayVersion: "24H2", Build: 26100, UBR: 7309}
	f, st := classifyBuild(client)
	if st != StatusVulnerable || f.FixedUBR != 10248 || f.Server {
		t.Fatalf("client 26100.7309 → %s %+v", st, f)
	}
	server := OSInfo{ProductName: "Windows Server 2025 Datacenter", Build: 26100, UBR: 7309}
	f, st = classifyBuild(server)
	if st != StatusVulnerable || f.FixedUBR != 34029 || f.KB != "KB5134635" {
		t.Fatalf("server 26100.7309 → %s %+v", st, f)
	}
	if _, st := classifyBuild(OSInfo{ProductName: "Windows Server 2025 Datacenter", Build: 26100, UBR: 34029}); st != StatusPatched {
		t.Fatal("server 26100.34029 must be patched")
	}
	// The client and server thresholds differ: client .10248 patched.
	if _, st := classifyBuild(OSInfo{ProductName: "Windows 11 Pro", Build: 26100, UBR: 10248}); st != StatusPatched {
		t.Fatal("client 26100.10248 must be patched")
	}
}

func TestClassifyBuildUnlisted(t *testing.T) {
	f, st := classifyBuild(OSInfo{ProductName: "Windows Server 2016 Standard", Build: 14393, UBR: 9999})
	if st != StatusUnlisted || f.ListedByMSRC {
		t.Fatalf("14393 → %s listed=%v", st, f.ListedByMSRC)
	}
	if _, st := classifyBuild(OSInfo{ProductName: "Windows 11 Home", Build: 22631, UBR: 100}); st != StatusUnlisted {
		t.Fatal("Win11 23H2 must be unlisted")
	}
}

const webConfigDNN = `<configuration>
  <appSettings><add key="Site" value="DNN" /></appSettings>
  <connectionStrings><add name="SiteSqlServer" connectionString="Server=db01;Database=dnn;Password=hunter2" /></connectionStrings>
  <system.web>
    <machineKey validationKey="1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF" decryptionKey="FEDCBA0987654321FEDCBA0987654321" validation="3DES" decryption="3DES" />
    <httpRuntime targetFramework="4.7.2" />
  </system.web>
</configuration>`

const webConfigNoKey = `<configuration>
  <connectionStrings><add name="db" connectionString="Server=s;Password=x" /></connectionStrings>
  <system.web />
</configuration>`

const webConfigRunAll = `<configuration><system.web><httpRuntime targetFramework="4.5" /></system.web>
  <system.webServer><modules runAllManagedModulesForAllRequests="true" /></system.webServer></configuration>`

const dirXOutput = ` Volume in drive C is OS
 Directory of C:\inetpub\wwwroot

12/08/2026  10:00 AM    <DIR>          .
12/08/2026  10:01 AM             6,499 WEB~1.CON      web.config
12/08/2026  10:01 AM             8,120 MACHINE~1.CON  machineKey.config
12/08/2026  10:02 AM            12,288             logo.png`

func hostFixtures(extras map[string]string) *fakeRunner {
	m := map[string]string{
		"reg HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion": "    ProductName    REG_SZ    Windows Server 2022 Standard\n    DisplayVersion    REG_SZ    2022\n    CurrentBuildNumber    REG_SZ    20348\n    UBR    REG_DWORD    0x1708",
		"wmic": "HotFixID\nKB5132061\nKB5133464\n",
		"reg HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters": "    EnableHttp2Tls    REG_DWORD    0x1",
		"appcmd":                           "C:\\inetpub\\wwwroot\n",
		"C:\\inetpub\\wwwroot":             dirXOutput,
		"C:\\inetpub\\wwwroot\\web.config": webConfigDNN,
	}
	for k, v := range extras {
		m[k] = v
	}
	return &fakeRunner{out: m}
}

func TestRunHostExposedRCE(t *testing.T) {
	r := hostFixtures(nil)
	rep, err := runWith("windows", Options{}, r)
	if err != nil {
		t.Fatal(err)
	}
	if rep.PatchStatus != StatusVulnerable {
		t.Fatalf("patch status = %s", rep.PatchStatus)
	}
	if rep.Exposure.Tier != TierRCE {
		t.Fatalf("tier = %s, want %s; reasons=%v", rep.Exposure.Tier, TierRCE, rep.Exposure.Reasons)
	}
	s := rep.Sites[0]
	if s.ShortName != "WEB~1.CON" {
		t.Fatalf("short name = %q", s.ShortName)
	}
	if s.SplitConfigShortName == "" {
		t.Fatal("machineKey.config short name must be discovered")
	}
	if s.MachineKeyExplicit == nil || !*s.MachineKeyExplicit {
		t.Fatal("machineKey must be detected")
	}
	if s.RunAllManagedTrue == nil || *s.RunAllManagedTrue {
		t.Fatal("runAllManaged must be false")
	}
	if s.Role != "DNN" {
		t.Fatalf("role hint = %q", s.Role)
	}
	if rep.KBSeen == nil || !*rep.KBSeen {
		t.Fatal("KB5133464 present in fixtures; must be seen")
	}
}

func TestRunHostPatched(t *testing.T) {
	r := hostFixtures(map[string]string{
		"reg HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion": "    ProductName    REG_SZ    Windows Server 2022 Standard\n    CurrentBuildNumber    REG_SZ    20348\n    UBR    REG_DWORD    0x1780", // 6016
	})
	rep, err := runWith("windows", Options{}, r)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Exposure.Tier != TierPatched {
		t.Fatalf("tier = %s (%v)", rep.Exposure.Tier, rep.Exposure.Reasons)
	}
}

func TestRunHostHttp2Disabled(t *testing.T) {
	r := hostFixtures(map[string]string{
		"reg HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters": "    EnableHttp2Tls    REG_DWORD    0x0",
	})
	rep, err := runWith("windows", Options{}, r)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Exposure.Tier != TierMitigated {
		t.Fatalf("tier = %s", rep.Exposure.Tier)
	}
}

func TestRunHostCachedLeakOnly(t *testing.T) {
	// web.config without an explicit machineKey: config leak, not RCE.
	r := hostFixtures(map[string]string{
		"C:\\inetpub\\wwwroot\\web.config": webConfigNoKey,
	})
	rep, err := runWith("windows", Options{}, r)
	if err != nil {
		t.Fatal(err)
	}
	if got := rep.Exposure.Tier; got != TierConfigLeak {
		t.Fatalf("tier = %s, want %s (%v)", got, TierConfigLeak, rep.Exposure.Reasons)
	}
}

func TestRunHostRunAllBlocksConfigRoute(t *testing.T) {
	r := hostFixtures(map[string]string{
		"C:\\inetpub\\wwwroot\\web.config": webConfigRunAll,
	})
	rep, err := runWith("windows", Options{}, r)
	if err != nil {
		t.Fatal(err)
	}
	if got := rep.Exposure.Tier; got != TierCachedLeak {
		t.Fatalf("tier = %s, want %s", got, TierCachedLeak)
	}
}

func TestRunHostNonWindows(t *testing.T) {
	if _, err := runWith("darwin", Options{}, hostFixtures(nil)); err == nil {
		t.Fatal("non-Windows must be refused")
	}
}

func TestShortNameParse(t *testing.T) {
	if got := shortNameFor(dirXOutput, "web.config"); got != "WEB~1.CON" {
		t.Fatalf("short name = %q", got)
	}
	if got := shortNameFor(dirXOutput, "logo.png"); got != "" {
		t.Fatalf("long-only file has a short name: %q", got)
	}
}

func TestRunnerAllowlistRefusesRogueCommand(t *testing.T) {
	// The default runner only executes the read-only allowlist. Any other
	// binary, or cmd with a non-read subcommand, must be refused in code
	// before exec happens.
	if _, err := NewRunner().Run("cmd", "/c", "del", "C:\\x"); err == nil {
		t.Fatal("del must be refused")
	}
	if _, err := NewRunner().Run("powershell", "-c", "ls"); err == nil {
		t.Fatal("powershell must be refused")
	}
	if _, err := NewRunner().Run("cmd", "/c", "dir", "/x", "C:\\"); err != nil {
		if runtime.GOOS == "windows" {
			t.Fatalf("cmd /c dir must be allowed: %v", err)
		} else {
			t.Logf("allow-path skipped off-Windows: %v", err) // "cmd" not in PATH
		}
	}
}
