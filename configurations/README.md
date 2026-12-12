# NemesIIS configurations

This directory contains portable Dynatrace and OneAgent configuration for the
NemesIIS detection kit.

## Configuration areas

- [`process`](./process/) — IIS deep monitoring, incoming HTTP business-event
  capture, response evidence capture, and end-to-end verification.
- [`network`](./network/) — detailed OneAgent network connection monitoring for
  host/process-to-peer investigation context.
- [`runtime_application_protection`](./runtime_application_protection/) —
  block command injection in IIS worker processes. The rule is ordered first
  so a broader monitor rule cannot hide it.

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
