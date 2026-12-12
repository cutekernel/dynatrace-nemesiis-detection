# Customer Runbook: Dynatrace IIS Monitoring and NemesIIS Evidence Capture

This package configures Dynatrace OneAgent to:

1. Explicitly deep-monitor one IIS application pool.
2. Create candidate business events for either the NemesIIS cookieless URI structure or one of two research-known User-Agent values.
3. Capture the request path, observed `X-C` command header, response status, selected response headers, and request/response bodies.

The events are deliberately named `nemesiis.http.capture_candidate`: creation means a capture prefilter matched, not that exploitation succeeded. The verification DQL applies the full research logic after capture. The package does not exploit or scan IIS. Capture starts only after deployment and is not retroactive.

## Files

- `iis-process-deep-monitoring.json` — enables deep monitoring for a customer-supplied process-group ID.
- `nemesiis-body-capture.json` — captures the cookieless `/(X(...))/` URI candidate.
- `nemesiis-ua-cve-body-capture.json` — captures the exact known CVE PoC User-Agent pivot.
- `nemesiis-ua-go-body-capture.json` — captures the exact known Go User-Agent pivot.
- `iis-html-body-capture.json` — allows `text/html` payloads to be parsed as text.
- `verify-nemesiis-capture.dql` — verifies that business events are being produced.

Run all commands from this directory.

## Prerequisites

- Dynatrace SaaS environment with Grail and Business Events.
- OneAgent installed on the Windows IIS server in **Full-stack** mode.
- OneAgent version **1.279 or later**. A current supported version is recommended.
- The IIS application pool must be restarted after OneAgent installation or after enabling the required OneAgent features.
- `dtctl` installed and authenticated to the intended customer environment.
- Permission to read and write Dynatrace settings.
- Customer approval to capture HTTP payloads, which may contain secrets or personal data.

Confirm the target environment before making changes:

```bash
dtctl config current-context
dtctl config describe-context "$(dtctl config current-context)" --plain
dtctl auth whoami --plain
```

Do not continue if these commands identify the wrong customer environment.

## 1. Verify IIS full-stack monitoring

Generate ordinary traffic to the customer IIS site, then run:

```dql
fetch spans, from:now()-30m
| filter dt.agent.module.type == "iis"
| fields
    start_time,
    host.name,
    dt.process_group.id,
    dt.process_group.detected_name,
    dt.service.name,
    process.executable.name,
    dt.system.monitoring_source,
    dt.agent.module.version
| sort start_time desc
| limit 20
```

Expected values include:

- `process.executable.name = "w3wp.exe"`
- `dt.agent.module.type = "iis"`
- `dt.system.monitoring_source = "fullstack_host"`
- A non-null `dt.process_group.id`

Copy the correct IIS application pool's process-group ID:

```bash
export IIS_PROCESS_GROUP_ID="PROCESS_GROUP-REPLACE_ME"
export IIS_HOST_ID="HOST-REPLACE_ME"
```

If no IIS spans appear, stop. Verify that OneAgent is connected, the host uses Full-stack mode, the application pool has received traffic, and `w3wp.exe` was restarted after OneAgent installation.

## 2. Verify required OneAgent features

In Dynatrace, open:

**Settings → Collect and capture → General monitoring settings → OneAgent features**

Enable these features:

- `.NET Business Events`
- `Webserver Business Events`

Their setting keys are:

- `SENSOR_DOTNET_BIZEVENTS_HTTP_INCOMING`
- `SENSOR_WEBSERVER_BIZEVENTS_HTTP_INCOMING`

Restart the affected IIS application pool if either feature was newly enabled. Coordinate the restart through the customer's normal change process.

## 3. Check for existing settings

Avoid creating duplicate rules:

```bash
dtctl get settings \
  --schema builtin:process-group.monitoring.state \
  --scope "$IIS_PROCESS_GROUP_ID" \
  -o json --plain

dtctl get settings \
  --schema builtin:bizevents.http.incoming \
  --scope "$IIS_HOST_ID" \
  -o json --plain

dtctl get settings \
  --schema builtin:bizevents.http.capturing-variants \
  --scope environment \
  -o json --plain
```

Do not create another object if the process group already has `MONITORING_ON`, any of the four documented NemesIIS rule names already exists, or `text/html` is already configured as `Text`.

## 4. Validate all settings without changing the environment

```bash
dtctl create settings \
  -f ./iis-process-deep-monitoring.json \
  --schema builtin:process-group.monitoring.state \
  --scope "$IIS_PROCESS_GROUP_ID" \
  --validate-only

dtctl create settings \
  -f ./nemesiis-body-capture.json \
  --schema builtin:bizevents.http.incoming \
  --scope "$IIS_HOST_ID" \
  --validate-only

dtctl create settings \
  -f ./nemesiis-winsxs-body-capture.json \
  --schema builtin:bizevents.http.incoming \
  --scope "$IIS_HOST_ID" \
  --validate-only

dtctl create settings \
  -f ./nemesiis-ua-cve-body-capture.json \
  --schema builtin:bizevents.http.incoming \
  --scope "$IIS_HOST_ID" \
  --validate-only

dtctl create settings \
  -f ./nemesiis-ua-go-body-capture.json \
  --schema builtin:bizevents.http.incoming \
  --scope "$IIS_HOST_ID" \
  --validate-only

dtctl create settings \
  -f ./iis-html-body-capture.json \
  --schema builtin:bizevents.http.capturing-variants \
  --scope environment \
  --validate-only
```

All six commands must report `Validation passed`. Stop on any validation error; schema support can differ by tenant and OneAgent version.

## 5. Apply the settings

Run only the commands for settings that do not already exist:

```bash
dtctl create settings \
  -f ./iis-process-deep-monitoring.json \
  --schema builtin:process-group.monitoring.state \
  --scope "$IIS_PROCESS_GROUP_ID" \
  -o json --plain

dtctl create settings \
  -f ./nemesiis-body-capture.json \
  --schema builtin:bizevents.http.incoming \
  --scope "$IIS_HOST_ID" \
  -o json --plain

dtctl create settings \
  -f ./nemesiis-winsxs-body-capture.json \
  --schema builtin:bizevents.http.incoming \
  --scope "$IIS_HOST_ID" \
  -o json --plain

dtctl create settings \
  -f ./nemesiis-ua-cve-body-capture.json \
  --schema builtin:bizevents.http.incoming \
  --scope "$IIS_HOST_ID" \
  -o json --plain

dtctl create settings \
  -f ./nemesiis-ua-go-body-capture.json \
  --schema builtin:bizevents.http.incoming \
  --scope "$IIS_HOST_ID" \
  -o json --plain

dtctl create settings \
  -f ./iis-html-body-capture.json \
  --schema builtin:bizevents.http.capturing-variants \
  --scope environment \
  -o json --plain
```

Record each returned settings object ID in the customer's change ticket. These IDs are required for exact rollback.

## 6. Perform a benign end-to-end test

From an authorized system, send a harmless request to a non-sensitive page:

```bash
curl -i \
  "https://CUSTOMER_IIS_HOST/(X(validation))/nemesiis-capture-validation"
```

This tests only the cookieless prefilter without sending Unicode breakout characters, a VB carrier, a WebAdmin path, or an exploit payload. An HTTP `404` response is acceptable because the purpose is to verify that IIS and OneAgent observe the path.

Wait briefly for ingestion, then run `verify-nemesiis-capture.dql` in Dynatrace. Success means a new event has:

- `event.type = "nemesiis.http.capture_candidate"`
- `capture.reason = "cookieless_x_uri"`
- `assessment = "capture_candidate_only"` in the verification query
- A request path
- An HTTP response status
- A response body when the response is supported and non-empty

The request body will normally be empty for a `GET`.

## 7. Verify ongoing capture

```dql
fetch bizevents, from:now()-6h
| filter event.type == "nemesiis.http.capture_candidate"
| sort timestamp desc
```

Use `verify-nemesiis-capture.dql` to distinguish:

- `research_uri_match` — the cookieless structure and one of the researched URI breakout/carrier indicators are both present.
- `known_user_agent_pivot` — one of the two known User-Agent strings matched; this is a pivot, not proof.
- `capture_candidate_only` — the prefilter matched but the full research logic did not.

For captured candidates, inspect:

- `request.header.x_c`
- `response.body`
- `response.header.x_nemesiis`
- `response.header.x_vul_triggered`
- `response.header.x_marker`
- `response.status_code`

## Scope and limitations

- Scope the business-event rules to the affected IIS host, not the whole environment.
- Dynatrace joins triggers inside one capture rule with `AND`; separate rules implement the research query's `OR` between the URI technique and known User-Agent pivots.
- The cookieless prefilter requires both `/(X(` and `))/`. A separate `WinSxS` path prefilter covers changed User-Agent values and observed path variants.
- The post-capture DQL canonicalizes raw IIS and decoded .NET paths, including two URL-decoding passes, `%uXXXX` Unicode forms, curly quotes, whitespace substitutions, and indicators split across path and query fields.
- User-Agent values are weak, spoofable pivots. They are retained for coverage but are never described as proof.
- The looser prefilter is required because the OneAgent capture-rule matcher cannot express nested Boolean logic or decoding. Accuracy is applied by the verification DQL.
- A NemesIIS variant that has neither the researched cookieless structure, a `WinSxS` path, nor a known User-Agent will not trigger body capture.
- IIS and .NET instrumentation can emit two events for one request. Correlate by `trace.id`; do not treat duplicate rows as separate attacks.
- IIS module events commonly retain percent encoding and may include the query string in `request.path`; .NET module events commonly contain a decoded path without the query string. This is tenant-observed behavior, not a documented Dynatrace contract.
- `X-Marker: hackedhacked`, `NEMESIIS-END`, and the other response markers are optional confirmation alternatives. Their absence does not suppress warning-level request detection.
- Continue using IIS W3C and HTTPERR hunting for broad detection.
- Body capture may be limited by content type, payload size, compression, OneAgent support, and data-retention policy.
- Captured response bodies may expose machine keys, credentials, tokens, command output, or personal data. Restrict access and retention accordingly.
- This configuration does not capture historical requests.

## Rollback

Delete only the object IDs recorded during deployment:

```bash
dtctl delete settings CUSTOMER_PROCESS_MONITORING_OBJECT_ID
dtctl delete settings CUSTOMER_COOKIELESS_CAPTURE_OBJECT_ID
dtctl delete settings CUSTOMER_WINSXS_CAPTURE_OBJECT_ID
dtctl delete settings CUSTOMER_CVE_UA_CAPTURE_OBJECT_ID
dtctl delete settings CUSTOMER_GO_UA_CAPTURE_OBJECT_ID
dtctl delete settings CUSTOMER_HTML_VARIANT_OBJECT_ID
```

Validate a deletion first if required by the customer's change process:

```bash
dtctl delete settings CUSTOMER_OBJECT_ID --validate-only
```
