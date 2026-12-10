// Package host: read-only Windows posture assessment for CVE-2026-145705.
//
// The question host mode answers, in order:
//  1. Is the http.sys hotfix of 8 December 2026 installed? (decided on the
//     OS build + UBR, corroborated by the KB number)
//  2. Does http.sys still speak HTTP/2 or HTTP/3? (the transports whose
//     range builder carries the bug; HTTP/1.1 is not affected)
//  3. Is the web.config route open? (8.3 short name present, ASP.NET does
//     not handle every request, an explicit machineKey in the file)
package host

import "strings"

// Family is one Windows release family Microsoft's advisory covers.
//
// Sources for every number (see the blog post's reference list): the
// Microsoft security update list for CVE-2026-145705 and the researchers'
// fix table on iis2bleed.com. FixedUBR is the lowest UBR of the 8 December
// 2026 update for that family. KB is the LCU identifier. Do not edit these
// numbers from memory.
type Family struct {
	Build        int    // OS build (CurrentBuildNumber)
	Name         string // human-readable, client or server as named by Microsoft
	Server       bool   // server edition of this build number
	FixedUBR     int    // minimum patched UBR
	KB           string // December 2026 LCU for the family
	ListedByMSRC bool   // absence means "Microsoft lists no update for this build"
}

// families lists every build the advisory names, plus the important
// unlisted neighbours a fleet actually runs. Server 2025 and Windows 11
// 24H2 share build 26100; ProductName disambiguates.
func families() []Family {
	return []Family{
		// Server 2025 shares the 26100 build family with Windows 11 24H2.
		// disambiguated below; see classifyBuild.
		{Build: 17763, Name: "Windows Server 2019 / Windows 10 1809", Server: true, FixedUBR: 9623, KB: "KB5134640", ListedByMSRC: true},
		{Build: 17763, Name: "Windows Server 2019 / Windows 10 1809", FixedUBR: 9623, KB: "KB5134640", ListedByMSRC: true},
		{Build: 19044, Name: "Windows 10 21H2", FixedUBR: 7940, KB: "KB5134642", ListedByMSRC: true},
		{Build: 19045, Name: "Windows 10 22H2", FixedUBR: 7940, KB: "KB5134642", ListedByMSRC: true},
		{Build: 20348, Name: "Windows Server 2022", Server: true, FixedUBR: 6016, KB: "KB5133464", ListedByMSRC: true},
		{Build: 26100, Name: "Windows Server 2025", Server: true, FixedUBR: 34029, KB: "KB5134635", ListedByMSRC: true},
		{Build: 26100, Name: "Windows 11 24H2", FixedUBR: 10248, KB: "KB5135566", ListedByMSRC: true},
		{Build: 26200, Name: "Windows 11 25H2", FixedUBR: 10248, KB: "KB5135566", ListedByMSRC: true},
		{Build: 26300, Name: "Windows 11 26H2", FixedUBR: 10248, KB: "KB5135566", ListedByMSRC: true},
		{Build: 28000, Name: "Windows 11 26H1", FixedUBR: 3779, KB: "KB5135564", ListedByMSRC: true},
		// Not listed by Microsoft for this CVE; the iis2bleed researchers
		// did not examine them either. Reported as unlisted, never guessed.
		{Build: 14393, Name: "Windows Server 2016", Server: true},
		{Build: 22621, Name: "Windows 11 22H2"},
		{Build: 22631, Name: "Windows 11 23H2"},
	}
}

// Status values for OSInfo.Status.
const (
	StatusPatched    = "patched"
	StatusVulnerable = "vulnerable"
	StatusUnlisted   = "unlisted"
)

// OSInfo is the Windows-NT tree read (or its injected test equivalent).
type OSInfo struct {
	ProductName    string
	DisplayVersion string
	Build          int // CurrentBuildNumber
	UBR            int
	KbInstalled    []string // HotFixID list, e.g. {"KB5134635", ...}
}

// classifyBuild maps an OSInfo to a Family and a Status. The Server flag on
// OSInfo comes from ProductName containing "Server".
func classifyBuild(in OSInfo) (Family, string) {
	server := strings.Contains(in.ProductName, "Server")
	for _, f := range families() {
		if f.Build != in.Build || f.Server != server {
			continue
		}
		if !f.ListedByMSRC {
			return f, StatusUnlisted
		}
		if in.UBR >= f.FixedUBR {
			return f, StatusPatched
		}
		return f, StatusVulnerable
	}
	// Same build number, but the edition is not among the advisory rows.
	f := in.Build // fall through with a synthetic family
	_ = f
	fam := Family{Build: in.Build, Name: "build " + itoa(in.Build) + " (edition not covered by the advisory rows)"}
	return fam, StatusUnlisted
}

// kbExpected reports whether the December LCU of the mapped family is in
// the installed list. Corroboration only: the build/UBR decides.
func kbExpected(f Family, in OSInfo) (bool, bool) {
	if !f.ListedByMSRC {
		return false, false
	}
	for _, kb := range in.KbInstalled {
		if strings.EqualFold(strings.TrimSpace(kb), f.KB) {
			return true, true
		}
	}
	return false, true
}

// itoa without strconv, so facts stays dependency-light.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
