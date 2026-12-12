# Dynatrace NemesIIS Detection Kit

Customer-ready Dynatrace content for detecting, investigating, and responding
to **NemesIIS (CVE-2026-142748)** activity on Microsoft IIS.

The kit combines OneAgent business-event capture, normalized request detection,
Davis custom alerts, runtime exposure assessment, a response dashboard, and
optional, yet recommended, OneAgent network-flow visibility.

## Dashboard demo

![NemesIIS dashboard demonstration](./dashboards/chrome_15giG9gYXq.gif)

[Open the dashboard demonstration directly](./dashboards/chrome_15giG9gYXq.gif).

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

## Guided deployment

Deploy the components in this order:

1. **Prepare IIS and capture evidence.** Follow

   [IIS deep monitoring and business-event capture](./configurations/process/dynatrace-iis-deep-monitoring.md).
    Validate all settings before applying them.
2. **Import the dashboard.** Follow the

   [dashboard guide](./dashboards/README.md), then import
    [`nemesiis-detection-response.json`](./dashboards/nemesiis-detection-response.json).
3. **Install the alerts.** Follow the

   [custom Davis alert guide](./custom_alerts/README.md). Replace the portable
    actor placeholder and validate each detector before enabling it.
4. **Optionally enable network flows.** Follow the

   [OneAgent network-flow guide](./configurations/network/README.md) to add
    host/process-to-peer connection context.
5. **Run an authorized validation request** and execute

   [`verify-nemesiis-capture.dql`](./configurations/process/verify-nemesiis-capture.dql)
    to confirm end-to-end capture and normalization.

## Prerequisites

- Dynatrace SaaS with Grail and Davis Anomaly Detection
- OneAgent full-stack monitoring on the IIS hosts
- Webserver Business Events and .NET Business Events enabled
- permission to manage Settings 2.0, dashboards, and anomaly detectors
- `dtctl` installed and authenticated for automated configuration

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

- [`configurations`](./configurations/README.md) — deployment order and safety
guidance for all Dynatrace and OneAgent settings
- [`configurations/process`](./configurations/process/README.md) — IIS deep
monitoring, business-event capture, and verification DQL
- [`configurations/network`](./configurations/network/README.md) — OneAgent
network-flow configuration and validation
- [`custom_alerts`](./custom_alerts/README.md) — portable Davis anomaly
detectors
- [`dashboards`](./dashboards/README.md) — dashboard prerequisites,
installation, validation, and demo
