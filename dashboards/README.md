# NemesIIS dashboard

This directory contains the customer-facing Dynatrace dashboard for NemesIIS
detection, exposure assessment, investigation, and response.

## Files

- [`nemesiis-detection-response.json`](./nemesiis-detection-response.json) —
  importable Dynatrace dashboard definition.
- [`chrome_15giG9gYXq.gif`](./chrome_15giG9gYXq.gif) — dashboard demonstration
  for GitHub and other Markdown viewers.

## Dashboard demonstration

![Animated demonstration of the NemesIIS Dynatrace dashboard](./chrome_15giG9gYXq.gif)

## Before importing

Configure and validate the
[IIS business-event capture](../configurations/process/README.md) first. The
dashboard expects:

- IIS logs, spans, metrics, and Smartscape process metadata
- `nemesiis.http.capture_candidate` business events
- Webserver Business Events and .NET Business Events where response
  confirmation is required

Without those sources, tiles can legitimately show no data or an unverified
runtime state.

## Import

Import `nemesiis-detection-response.json` through Dynatrace Dashboards or apply
it with `dtctl`. Review the target environment and use a dry run before updating
an existing dashboard.

After import:

1. Select the intended IIS hosts, sites, and processes.
2. Verify the candidate-assessment tile shows recent test traffic.
3. Confirm encoded IIS and decoded .NET copies correlate to the same trace.
4. Validate that exposure and exploitation-proof states remain distinct.

## Detection semantics

- **Potential or warning activity** means normalized request indicators were
  observed without confirmation.
- **Affected or critical** requires at least one available response proof
  signal. `X-Marker`, `NEMESIIS-END`, and other markers are optional
  alternatives.
- **Vulnerable or high** is runtime exposure and does not prove exploitation.
