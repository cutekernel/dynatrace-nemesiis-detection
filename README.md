# Dynatrace NemesIIS Detection Kit

Customer-ready Dynatrace content for detecting, investigating, and responding
to **NemesIIS (CVE-2026-142748)** activity on Microsoft IIS.

The kit combines OneAgent business-event capture, normalized request detection,
Davis custom alerts, runtime exposure assessment, a response dashboard, and
optional, yet recommended, OneAgent network-flow visibility.

## Quick setup (recommended)

The fastest way to apply the Dynatrace **detection settings** is the interactive
script. You do not need to run the area-specific JSON or `dtctl` recipes by
hand.

1. Install `dtctl` and Python 3. OneAgent must be full-stack on the IIS hosts.
2. From [`configurations`](./configurations/):

   ```bash
   ./configure-nemesiis-detection.py
   ```

3. Choose a `dtctl` context (or create one with OAuth or an API token).
4. Use the menu in this order: **Network** → **Process** → **Runtime
   application protection** → **Show current status**.
5. Stop when status prints **COMPLETE**. Restart `w3wp.exe` after RAP changes.

The script previews every change and asks before it writes. HTTP business-event
capture is optional. Full walkthrough:
[configurations/README.md](./configurations/README.md).

Then import the dashboard and alerts (steps 2–3 below). The script does not
install those.

## Dashboard demo

![NemesIIS dashboard demonstration](./dashboards/chrome_15giG9gYXq.gif)

## What this kit detects

- **Critical — confirmed exploitation evidence:** response headers, response
markers, or disclosed machine-key material associated with an IIS host.
- **Warning — suspicious NemesIIS activity:** normalized request evidence
without confirmation on the same trace.
- **High — vulnerable .NET runtime exposure:** susceptible classic ASP.NET
runtime versions grouped by IIS host and application-pool process.
- **Investigation context:** source IPs, traces, processes, IIS sites, runtime
versions, captured request evidence, and optional network peers.

`X-Marker: hackedhacked`, `NEMESIIS-END`, `NEMESIIS-RCE`, and NemesIIS response
headers are independent, optional confirmation signals. Their absence does not
prevent warning-level request detection.

## Encoding-resistant request detection

The request logic handles:

- percent-encoded and double-percent-encoded URLs
- `%uXXXX` Unicode encoding
- straight and curly quote variants
- encoded spaces, slashes, backslashes, commas, and parentheses
- spaces, tabs, and line breaks between `Shared`, `Sub`, and `New`
- legacy multi-dot traversal
- indicators split between request path and query parameters
- encoded IIS and decoded .NET OneAgent representations
- the `aspnet_webadmin/default.aspx`, `aspnet_webadmin/default.asp`, and
`ram-site-accountpage/Logon.aspx` path variants

## Full kit after the script

After status is **COMPLETE**, finish the kit in this order:

1. **Detection settings** — already done if you used
   [`configure-nemesiis-detection.py`](./configurations/configure-nemesiis-detection.py).
   Manual alternative:
   [IIS deep monitoring and business-event capture](./configurations/process/dynatrace-iis-deep-monitoring.md).
2. **Import the dashboard.** Follow the

   [dashboard guide](./dashboards/README.md), then import
    [`nemesiis-detection-response.json`](./dashboards/nemesiis-detection-response.json).
3. **Install the alerts.** Follow the

   [custom Davis alert guide](./custom_alerts/README.md). Replace the portable
    actor placeholder and validate each detector before enabling it.
4. **Network flows** — already applied if you used the script. Manual
   alternative: [OneAgent network-flow guide](./configurations/network/README.md).
5. **Run an authorized validation request** and execute

   [`verify-nemesiis-capture.dql`](./configurations/process/verify-nemesiis-capture.dql)
    to confirm end-to-end capture and normalization.

## Prerequisites

- Dynatrace SaaS with Grail and Davis Anomaly Detection
- OneAgent full-stack monitoring on the IIS hosts
- permission to manage Settings 2.0, dashboards, and anomaly detectors
- `dtctl` installed (the setup script can authenticate with OAuth or a token)
- Webserver Business Events and .NET Business Events only if you enable
  optional HTTP body capture

.NET Business Events are required for response-body and response-header
confirmation. IIS module events still contribute encoded request evidence but
may not expose those response fields.

## Important limitations

- A request match indicates an exploitation attempt or strong suspicious
activity; it does not by itself prove code execution.
- Confirmation depends on available response evidence and may be absent from a
successful request.
- The package does not provide EDR-grade DLL-load, in-memory shellcode,
registry, scheduled-task, WMI, Defender, or process-ancestry telemetry.
- Forged authentication using stolen machine keys can resemble an ordinary
HTTP `200` response.
- Capture is not retroactive and can be affected by content type, compression,
payload size, OneAgent support, and retention policy.

## Data handling

Captured request and response data may contain machine keys, credentials,
tokens, command output, personal data, and internal network addresses. Obtain
approval, restrict access, minimize retention, and follow the
privacy and change-management policies.

## Package structure

- [`configurations`](./configurations/README.md) — **start here:**
  [`configure-nemesiis-detection.py`](./configurations/configure-nemesiis-detection.py)
  applies network, IIS process, and RAP settings from one menu
- [`configurations/process`](./configurations/process/README.md) — IIS deep
monitoring, business-event capture, and verification DQL
- [`configurations/network`](./configurations/network/README.md) — OneAgent
network-flow configuration and validation
- [`custom_alerts`](./custom_alerts/README.md) — portable Davis anomaly
detectors
- [`dashboards`](./dashboards/README.md) — dashboard prerequisites,
installation, validation, and demo
