# Detection pack: CVE-2026-145705 (iis2bleed)

Everything here is derived from the sources listed at the bottom. Each rule
quotes its source; nothing is guessed.

## What the attack leaves behind

| Stage | Where | Signal |
| --- | --- | --- |
| Staging | IIS W3C logs (`u_ex*.log`) | GET with `~` in `cs-uri-stem` answered 404. `sc-win32-status` **0** means the short name exists (`WEB~1.CON`); guesses log 2 |
| The over-read | IIS W3C logs | 206 replies for a static file from the same client IP, right after the short-name 404s. The 206s are the differentiator — 8.3 enumeration scanners produce the 404s alone |
| Mitigated staging | IIS W3C logs | `404.5` = the `~` deny rule blocked it; `404.7` = a real-name config file was refused; `404.3` = a backup/refused extension was requested. Attempted staging is still visible after the workaround |
| On the wire | TLS-terminating proxy | A multipart 206 whose extra part carries `Content-Range: bytes N-(N-2)/size` — printed end below start. Suricata cannot compare the numbers; the request-side rule below is what it can see |
| Crash path | Windows System log | Event ID 1001 (BugCheck) with bugcheck `0x3B` (small-part copy path) or `0x12E` (kernel fragment cache, non-IIS http.sys apps). Repeated 0x3B can be failed attempts, per the researchers |
| Fallback IR triage | Process telemetry | Processes started by `w3wp.exe` / the app-pool identity, web shells in the web root — the machineKey route ends in code execution |

## Contents

- `sigma/` — the two IIS rules (standalone + correlation) and the bugcheck rule.
- `ids/suricata.rules` — the request-side fingerprint, plus a cleartext HTTP/1.1 fallback.
- `siem/` — Splunk, Elastic (KQL + EQL), Microsoft Sentinel and Microsoft 365
  Advanced Hunting queries.
- `osquery/osquery-iis2bleed.conf` — transport switches, hotfix state, IIS role.

## On the short-name 404s

Ordinary 8.3-enumeration scanners spray short-name 404s at every IIS site,
so a tilde 404 alone is not proof of anything. The staged attack pairs them
with 206 range replies from the same client within a short window; that is
what `hunt` mode and the correlation rule key on. The researchers note that
the short name that exists logs Win32 status 0 and guesses log 2 — a run of
`0`s followed by 206s is the strongest form of the signature.

## Public verifier traffic will look like staging

Public fingerprint checkers for CVE-2026-145705 appeared on GitHub within
hours of the 9 December write-ups (see the release post's references). Their
traffic is intentionally identical to attack staging — cache-warming GETs,
`WEB~1.CON` 404s, a sweep of ranged GETs — because they re-implement the
documented verification, not because they attack. The request-side Suricata
rule and `hunt` correlation below fire on them exactly as they fire on an
actor. Attribution, not detection, is the hard part now: correlate scanner
traffic with your own scheduled assessments before escalating. None of this
changes the rules; it changes who you call first.

## Sources

Every rule carries its source in a comment. Primary sources:

1. iis2bleed.com — "How to spot an attempt", the Win32 status 0/2 detail, the
   404.5/404.7/404.3 codes and the wire-level `bytes N-(N-2)/size` indicator.
2. Equixly, "iis2bleed (CVE-2026-145705): How an http.sys crash became RCE
   on IIS" — bugchecks 0x3B/0x12E, crash thresholds.
3. Microsoft Security Update Guide, CVE-2026-145705 — the fixed builds.
4. The `hunt` implementation in this repository encodes the same correlation
   (see `internal/hunt`).
