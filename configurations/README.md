# NemesIIS configurations

This directory contains portable Dynatrace and OneAgent configuration for the
NemesIIS detection kit.

## Interactive CLI

From this directory:

```bash
./configure-nemesiis-detection.py
```

Without `--context`, choose a known dtctl context or set one up. New contexts can
use **OAuth** (browser login via `dtctl auth login`) or an **API token** (input is
hidden and never printed). Pass `--context <name>` to skip the picker.

The menu previews every change and asks before applying. It wraps
[`network/configure-network-flows.py`](./network/configure-network-flows.py) and
[`runtime_application_protection/configure-runtime-application-protection.py`](./runtime_application_protection/configure-runtime-application-protection.py),
disables IP masking (`builtin:preferences.ipaddressmasking`), and applies the
process capture package from [`process/dynatrace-iis-deep-monitoring.md`](./process/dynatrace-iis-deep-monitoring.md).

Optional flags: `--context`, `--process-group-id`, `--host-id`.

## Configuration areas

- [`process`](./process/) — IIS deep monitoring, incoming HTTP business-event
  capture, response evidence capture, and end-to-end verification.
- [`network`](./network/) — detailed OneAgent network connection monitoring and
  IP masking disablement for host/process-to-peer investigation context.
- [`runtime_application_protection`](./runtime_application_protection/) —
  monitor or block command injection in IIS worker processes. The selected
  rule is ordered first so a broader rule cannot hide it.

## Recommended order

1. Follow the [process configuration guide](./process/README.md).
2. Validate capture with
   [`verify-nemesiis-capture.dql`](./process/verify-nemesiis-capture.dql).
3. Optionally enable detailed flows using the
   [network configuration guide](./network/README.md).
4. Install the dashboard and alerts only after confirming that the required
   telemetry is present.

## Safety

Preview or validate every setting before applying it. Scope process capture to
the intended IIS hosts, record created object IDs for rollback, and review data
retention and access controls before enabling request or response body capture.

The files contain portable placeholders rather than customer credentials or
tenant-specific identifiers.
