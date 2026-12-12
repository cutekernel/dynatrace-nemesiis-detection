# NemesIIS Dynatrace Capture Package

Start with [`dynatrace-iis-deep-monitoring.md`](./dynatrace-iis-deep-monitoring.md).

## Deployment order

1. Confirm the correct Dynatrace environment and authenticated user.
2. Verify IIS spans show `dt.system.monitoring_source = "fullstack_host"`.
3. Identify the customer's IIS process-group ID.
4. Confirm the `.NET Business Events` and `Webserver Business Events` features are enabled.
5. Check that equivalent settings do not already exist.
6. Run all six `--validate-only` commands.
7. Apply only missing settings and record their object IDs.
8. Send the documented benign validation request.
9. Run `verify-nemesiis-capture.dql`.

## Configuration files

- [`iis-process-deep-monitoring.json`](./iis-process-deep-monitoring.json)
- [`nemesiis-body-capture.json`](./nemesiis-body-capture.json)
- [`nemesiis-winsxs-body-capture.json`](./nemesiis-winsxs-body-capture.json)
- [`nemesiis-ua-cve-body-capture.json`](./nemesiis-ua-cve-body-capture.json)
- [`nemesiis-ua-go-body-capture.json`](./nemesiis-ua-go-body-capture.json)
- [`iis-html-body-capture.json`](./iis-html-body-capture.json)

The JSON files contain no tenant-specific IDs. Supply the process-group ID for deep monitoring and the IIS host ID for the four capture rules through `--scope`.

## Important

HTTP body capture can collect secrets and personal data. Obtain customer approval, restrict access to the resulting business events, and follow the customer's retention and change-management policies.

`nemesiis.http.capture_candidate` means a collection prefilter matched. It is not proof of NemesIIS or successful exploitation. Run [`verify-nemesiis-capture.dql`](./verify-nemesiis-capture.dql) to apply the research-backed URI and User-Agent assessment.

The capture rules preserve `request.path`, query parameters, and the optional
`X-Marker` response header. The verification query combines and canonicalizes
them before matching percent-encoded IIS and decoded .NET representations.
