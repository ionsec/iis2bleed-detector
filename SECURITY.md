# Security policy

## Supported

The main branch and tagged releases at v1.0.0 and later.

## Reporting

Open a private security advisory under the Security tab of this repository,
or contact IONSEC through https://ionsec.io. This tool reads Windows state
and, in `probe` mode, sends one malformed HTTP ranged request by design.
Reports about unexpected network behavior or crash risk on the target are
security reports here and are treated as such.

## Scope

- `probe` must never send more than the documented single two-range request,
  must refuse target files under 4096 bytes, and must cap the overshoot at
  2048 bytes.
- `host` must stay read-only: reg query, wmic qfe, appcmd list and
  dir /x / type reads only; the allowlist lives in
  `internal/host/execRunner.Run`.
- The tool never writes to the target, never executes code on the target,
  and never stores the parts it reads unless explicitly asked
  (`--show-leak`).
