# iis2bleed-detector

Read-only detection and validation tooling for **CVE-2026-145705 (iis2bleed)** —
the stale range count in Windows `http.sys` over HTTP/2 and HTTP/3, fixed by
Microsoft on 8 December 2026. AGPL-3.0.

On IIS the over-read returns bytes past a cached file — up to and including
`web.config`, whose `machineKey` leads to authenticated-looking code
execution on ASP.NET Web Forms (the researchers demonstrated it on DNN in
39 unauthenticated requests). One malformed request can also bugcheck the
host (0x3B) or, on kernel fragment-cache applications, crash with 0x12E.
The write-up behind this tool is at <https://iis2bleed.com>.

Three modes:

| Mode | What it does | Sends anything? |
|------|--------------|-----------------|
| `probe` | One HTTP/2 two-range request against a static file you name; classifies the reply as over-read observed / not observed | **Yes — the malformed range request of the CVE itself**, with two hard rails in code: refuses target files under 4096 bytes (small parts take the kernel copy path that can bugcheck the host) and caps the over-read at 2048 bytes. Discards the response body unless `--show-leak` |
| `host` | Local Windows posture: OS build vs the December 2026 fix, KB corroboration, http.sys transport switches, every site's 8.3 short name, explicit `machineKey`, `runAllManagedModulesForAllRequests`, existing `~` deny rule | never — read-only by allowlist (`reg query`, `wmic qfe`, `appcmd`, `dir /x`, `type`) |
| `hunt` | IIS W3C log scan: 8.3 short-name 404s (Win32 status 0 = the name exists) followed by 206 range replies from the same client | never |

## The read-only guarantee

`probe` sends exactly one ranged GET. It does not write, does not execute
code, and by default does not even keep the bytes it caused to leak. `host`
and `hunt` never touch the network. The command allowlist for `host` mode is
in code (`internal/host/execRunner.Run`) — anything outside it refuses
before exec, and the tests assert the refusals.

`probe` cannot verify a patch, only observe behavior for one request shape:
a single normal 206 is what a fixed build returns, but an edge cache can
also produce it. Verdict wording says exactly that.

## 1. Quick start (zero install)

Requires Go 1.27 (build with the latest patch release, 1.27.4 or newer, for
the standard-library security fixes). No CGO; **no external dependencies** —
standard library only.

```
CGO_ENABLED=0 go build -o iis2bleed-detector .
```

Prebuilt binaries are attached to the GitHub release:
`iis2bleed-detector-1.1.0-<os>-<arch>[.exe]` for linux/amd64, linux/arm64,
darwin/amd64, darwin/arm64, windows/amd64 and windows/arm64, with
`SHA256SUMS`. Verify the checksum before running.

```
# macOS (Apple Silicon)
./iis2bleed-detector-1.1.0-darwin-arm64 probe --url https://site.example/assets/some4kplus-file.png
# Windows (x64, elevated cmd, on the server itself)
iis2bleed-detector-1.1.0-windows-amd64.exe host
# Linux IR box with the IIS logs copied over
./iis2bleed-detector-1.1.0-linux-amd64 hunt --log logs/u_ex261209.log
```

### First-run license acceptance (open source)

The tool is AGPL-3.0 free software. Before the first `probe`/`host`/`hunt`
invocation it asks you to accept the license terms and shows what the tool
does and does not do — including the crash-risk rails of `probe`. `version`
and `--show-eula` work without acceptance.

```
# read the terms
./iis2bleed-detector-1.1.0 --show-eula
# interactive accept (TTY): prints terms, asks  Accept? [y/N]  — persists
# non-interactive accept (CI), persists:
./iis2bleed-detector-1.1.0-linux-amd64 --accept-eula host
# CI without persisting a file first? set the env var (accepts and persists):
IONSEC_EULA_ACCEPT=1 ./iis2bleed-detector-1.1.0-linux-amd64 probe --url https://...
```

Acceptance is stored per-user, version-stamped:

| OS | File |
|---|---|
| Linux / macOS | `~/.config/ionsec/iis2bleed-detector/eula` (or `$XDG_CONFIG_HOME`) |
| Windows | `%APPDATA%\ionsec\iis2bleed-detector\eula` |

Delete the file to clear the acceptance. Refused terms → exit 2, nothing runs.

## 2. Command reference

```
iis2bleed-detector <mode> [args] [flags]
```

| Flag | Applies to | Meaning | Default |
|------|-----------|---------|---------|
| `--format text\|json` | all | output format | `text` |
| `--out <file>` | all | write output to file (stdout suppressed) | off |
| `--quiet` | all | suppress stdout (errors still on stderr) | off |
| `--accept-eula` | all | accept the license terms non-interactively | off |
| `--show-eula` | all | print the terms and exit | off |
| `--url <https://host/file>` | probe | target static file, absolute URL | required |
| `--overshoot N` | probe | bytes past the file, 256..2048 | 2048 |
| `--timeout-sec N` | probe | per-request timeout | 20 |
| `--insecure-tls` | probe | skip certificate verification | true |
| `--show-leak` | probe | include the extra part's body, base64 | off |
| `--sweep` | probe | after the first probe, retry N=512 then 1024 (skip N already probed, N=0 and N ≥ file size); one malformed request per offset, stops at the first over-read and records `trigger_offset` — at most 3 extra requests | off |
| `--extra-root <dir>` | host | additional site roots (repeatable) | appcmd roots |
| `--log <file>` | hunt | IIS W3C log file (repeatable) | required |
| `--window-sec N` | hunt | correlation window 404→206 | 600 |

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | no over-read observed, no exposure findings, uncorrelated log noise only |
| 1 | over-read observed (probe), an exposure tier below patched (host), correlated findings (hunt) |
| 2 | invocation error (bad flags, refusal by a safety rail, non-Windows `host`, unreachable target) |

### probe verdicts

| Classification | Meaning |
|----------------|---------|
| `over-read observed` | multipart reply with an anomalous part — a `Content-Range` printed end below start, or more parts than satisfiable ranges. The over-read happened |
| `not observed` | single normal 206 covering the one satisfiable range — consistent with a patched build (not a proof; edge caches can produce the same shape) |
| `no range support` | 200/416 for a ranged request — the driver did not process ranges |
| `http/1.1 negotiated` | the endpoint speaks HTTP/1.1 to you; that path uses the sibling builder that is not affected. Retry over HTTP/2 |

Evidence lines list every part's `Content-Range`, body length and the
anomaly flags. Warnings fire when the reply carries CDN markers — the probe
may have tested the edge, not the origin.

**Offsets and `--sweep`.** The over-read reply depends on the overshoot N in
`Range: bytes=<size>-,<N>-`. Public testing of the bug
([shamo0/CVE-2026-145705-iis2bleed-Scanner](https://github.com/shamo0/CVE-2026-145705-iis2bleed-Scanner))
shows N=0 is a known non-trigger and N=512 is an empirically confirmed
trigger on IIS. The tool defaults to N=2048 (the researchers' own 2 KB
bound); `--sweep` retries 512 then 1024 with the same request shape when the
first probe reports `not observed`, stops at the first over-read, and
records which N triggered in `trigger_offset` — at most 3 extra requests,
same evidence-only discipline (bodies counted, not stored).

### host verdict tiers

| Tier | Meaning |
|------|---------|
| `machinekey-rce-route` | unpatched + HTTP/2 possible + a site has an 8.3 short name for web.config with an explicit machineKey and no `runAllManagedModulesForAllRequests` |
| `webconfig-leak` | same, without the explicit machineKey — connection strings and cached files leak |
| `cached-files-leak` | unpatched + HTTP/2 possible; cached files (including URL-authorized ones) can leak regardless of web.config |
| `http2-disabled` | the documented registry workaround is in place |
| `patched` | build/UBR at or above the family's December 2026 fix |

Windows builds Microsoft lists, with the fixed UBR per family: Server 2019 /
Win10 1809 (`17763.9623`, KB5134640), Win10 21H2/22H2 (`19044/19045.7940`,
KB5134642), Server 2022 (`20348.6016`, KB5133464), Server 2025
(`26100.34029`, KB5134635), Win11 24H2/25H2/26H2 (`26100/26200/26300.10248`,
KB5135566), Win11 26H1 (`28000.3779`, KB5135564). Server 2016 and Win11
22H2/23H2 are **not on the list** — unexamined, not cleared; the tool
reports them `unlisted` and never guesses. KB presence is corroborative
only; the build and UBR decide. These numbers come from the Microsoft
advisory as transcribed by iis2bleed.com — update them only from a source,
never from memory.

## 3. Detection pack

`detections/` holds the hunting content beside the detector — each rule
quotes its source: Sigma rules (standalone staging + correlation + bugcheck),
Suricata rules, Splunk / Elastic (KQL + EQL) / Sentinel / Microsoft 365
Advanced Hunting queries, and an osquery pack. Start with
[`detections/README.md`](detections/README.md) and
[`detections/hunt-guides/iis2bleed-checklist.md`](detections/hunt-guides/iis2bleed-checklist.md).

The IIS log signature (the researchers'): GET 404s whose `cs-uri-stem`
carries a tilde — with `sc-win32-status` 0, the short name exists — followed
by 206 replies for a static file from the same client. On a TLS-terminating
proxy: a multipart 206 whose extra part prints `Content-Range: bytes
N-(N-2)/size`, end below start, and repeated bugcheck 0x3B events.

## 4. Safety rails (in code, not prose)

- `probe` refuses target files below 4096 bytes — a smaller file makes the
  extra part small enough for the kernel copy path that can bugcheck the
  host (0x3B).
- `--overshoot` is clamped to 256..2048 — the researchers cap reads into
  unidentified memory at 2 KB; the probe uses the same bound.
- A stream reset mid-body (locked-page failure on uncommitted memory)
  classifies without raising; the report marks it `stream_truncated`.
- `host` runs no process that can write: its allowlist is three binaries
  plus `cmd /c dir|type`, and the tests police the refusals.

## 5. License and provenance

AGPL-3.0. Every verdict number in `internal/host/facts.go` carries its
source in the struct comment; the release blog post's reference list is the
canonical map.

## References

1. iis2bleed.com — the researchers' technical site (HWG Sababa + Equixly):
   root cause, crash paths, mitigations, detection.
2. Equixly — *iis2bleed: How an http.sys crash became RCE on IIS*,
   8 December 2026.
3. Microsoft Security Response Center — CVE-2026-145705, HTTP.sys Information
   Disclosure Vulnerability, updates of 8 December 2026.
4. The release post: *IIS2Bleed: a stale range count in http.sys, and the
   machineKey behind it* — <https://ionsec.io/resources/iis2bleed-http-sys-range-over-read-cve-2026-145705/>
5. Independent write-up, a Linux model of the stale range slot, and
   Sigma/Suricata rules: *CVE-2026-145705 leaks the IIS machineKey via one
   stale range slot* — <https://ahmedmemon.io/posts/iis2bleed-cve-2026-145705/>
