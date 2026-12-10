# Hunt checklist: iis2bleed (CVE-2026-145705)

Work down this list per server; the detector's `host` mode automates 1–5 and
`hunt` mode automates 6–7.

1. **Patch state** (decisive). OS build + UBR against the December 2026 fix:
   17763 → 9623 · 19044/19045 → 7940 · 20348 → 6016 · 26100 client → 10248 ·
   26100 Server 2025 → 34029 · 26200/26300 → 10248 · 28000 → 3779.
2. **Transports.** Does http.sys speak HTTP/2 (or HTTP/3)? Reg key
   `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\EnableHttp2Tls` —
   absent means enabled. `curl --http2` from outside answers with the
   negotiated version.
3. **8.3 short name of web.config.** `cmd /c dir /x C:\inetpub\<site>` —
   an 8.3 column value for web.config (WEB~1.CON) marks the cache-poisoning
   route. `fsutil 8dot3name strip /t /s /v <root>` lists every key that still
   refers to a short name.
4. **machineKey in web.config.** `<machineKey` with explicit keys, and
   whether `runAllManagedModulesForAllRequests="true"` appears (it closes
   the route when true, as on Umbraco).
5. **Split configuration.** `machineKey.config` / `connectionStrings.config`
   referenced via configSource — the researchers read those through their
   short names too.
6. **IIS logs.** 404s with `~` in cs-uri-stem, then 206s from the same
   client. Win32 status 0 on the 404 = the short name exists; 2 = a guess.
   404.5 = the "~" deny rule caught it; 404.7 = a real-name config; 404.3 =
   a backup file by name.
7. **If patched after exposure: rotate.** New machineKey, new connection
   passwords. A leaked key keeps working until replaced — patching alone
   does not invalidate it. Check processes spawned by w3wp.exe and for web
   shells before treating the server as clean.

Sources per step live in the blog post's reference list; the fixed-build
table is from Microsoft's CVE-2026-145705 advisory as transcribed by
iis2bleed.com.
