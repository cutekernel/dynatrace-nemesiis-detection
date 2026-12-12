# NemesIIS custom Davis alerts

This directory contains three portable, disabled-by-default Dynatrace record-based anomaly detectors:

- `confirmed-exploitation.json` — critical confirmed exploitation evidence, grouped per IIS host.
- `suspicious-activity.json` — warning-level NemesIIS indicators without confirmation, grouped per IIS host.
- `vulnerable-runtime.json` — high-priority vulnerable .NET runtime exposure, grouped per IIS host/process.

## Prerequisites

- Dynatrace SaaS with Grail and Davis Anomaly Detection.
- OneAgent full-stack monitoring for IIS.
- The NemesIIS business-event capture rules, producing `event.type == "nemesiis.http.capture_candidate"`.
- A service-user UUID with permission to execute the scheduled DQL and create anomaly detectors.

The detector JSON uses `00000000-0000-0000-0000-000000000000` as the portable actor placeholder. Replace it with the customer service-user UUID before validation or installation. All detectors are initially `"enabled": false`.

## Validate and install

For each file:

```bash
dtctl create anomaly-detector -f confirmed-exploitation.json --dry-run --plain
dtctl create anomaly-detector -f suspicious-activity.json --dry-run --plain
dtctl create anomaly-detector -f vulnerable-runtime.json --dry-run --plain
```

After reviewing the dry-run, remove `--dry-run` to create the disabled detectors. Enable them only after confirming the capture pipeline and expected result volume.

All three detectors set:

- `dt.alert_group = nemesiis`
- `cve = CVE-2026-142748`
- a stable `rule_id`
- `nemesiis.severity` for workflow routing

Dynatrace `event.type` does not directly encode Critical, High, or Warning. These labels are therefore stored in `nemesiis.severity`; notification workflows should route on that property.

## Operational behavior

- Confirmed exploitation scans a rolling 24-hour window and remains open per host while confirmed evidence is present. Its description includes the app pool, site, process, user agent, evidence signals, sample trace IDs, and shortened request paths. Source IPs are the IIS W3C `c-ip` values parsed from log lines that mention NemesIIS, `WinSxS`, or `aspnet_webadmin`. The scheduled detector query does not receive span `client.ip`, so the log line is the source that appears on the problem.
- Suspicious activity scans a rolling 15-minute window and excludes traces containing confirmation evidence.
- Request-path detection recognizes `WinSxS/...aspnet_webadmin.../default.aspx` and `default.asp`, plus the observed `WinSxS/...ram-site-accountpage.../Logon.aspx` variant.
- The warning detector canonicalizes both percent-encoded IIS and decoded .NET paths. It handles two URL-decoding passes, `%uXXXX` Unicode forms, curly-quote variants, flexible whitespace in `Shared Sub New`, multi-dot traversal, and indicators split across path and query fields.
- Confirmation includes `X-Marker: hackedhacked`, `NEMESIIS-RCE`, `NEMESIIS-END`, NemesIIS response headers, and machine-key disclosure evidence. These are optional alternatives: any one is sufficient, and none is required for warning-level request detection.
- Response-body and response-header confirmation depends on `.NET Business Events`; the IIS module can still contribute encoded request evidence but did not expose those response fields in tenant validation.
- Vulnerable runtime evaluates current Smartscape process metadata and remains open until the host/process no longer matches the vulnerable version list.

The evidence alerts execute every five minutes. Runtime exposure executes every fifteen minutes.
