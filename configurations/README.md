# NemesIIS detection configuration

Use **one script** to apply the Dynatrace settings this kit needs for
**NemesIIS (CVE-2026-142748)** detection:

[`configure-nemesiis-detection.py`](./configure-nemesiis-detection.py)

You do not need to run the area-specific scripts or paste Settings JSON by
hand. The menu previews every change and asks before it writes.

The script does **not** import the dashboard or Davis alerts. Do those after
status reports **COMPLETE**.

## Prerequisites

- Python 3
- `dtctl` on `PATH`
- Dynatrace permission to read and write Settings 2.0
- OneAgent **full-stack** on the IIS hosts
- OneAgent **1.337+** if you enable network connection monitoring

On hosts without a system keyring (containers, WSL, many Linux servers) the
script stores OAuth tokens in a local file (`DTCTL_TOKEN_STORAGE=file`).

## Run the script

From this directory:

```bash
chmod +x configure-nemesiis-detection.py
./configure-nemesiis-detection.py
```

Or:

```bash
python3 configure-nemesiis-detection.py
```

Confirm the banner and `dtctl auth whoami` show the **customer** environment
before you apply anything.

### Choose a context

If you omit `--context`, the script lists known `dtctl` contexts.

1. Select an existing context, or
2. **Set up a new context**:
   - **OAuth** — browser login (`dtctl auth login`)
   - **API token** — paste a platform/API token (input is hidden and never printed)

Skip the picker when you already have a context:

```bash
./configure-nemesiis-detection.py --context <dtctl-context>
```

## What to apply

Use the numbered menu. Recommended order:

1. **Show current status** — see what is already in place.
2. **Network**
   - Enable network connection monitoring (all connections, public and private peers).
   - Disable IP masking so new OneAgent data can keep full client IPs. Already
     captured spans stay masked.
   - **Both** runs those two steps, each with its own preview and confirm.
3. **Process (IIS deep monitoring; optional body capture)**
   - Enter the IIS process group ID (`PROCESS_GROUP-...`).
   - HTTP business-event capture is **optional** (`[y/N]`). If you enable it,
     enter the IIS host ID (`HOST-...`) and turn on **.NET Business Events**
     and **Webserver Business Events** in Dynatrace OneAgent features.
4. **Runtime application protection**
   - Choose **Monitor** (record command injection, allow the command) or
     **Block** (stop the instrumented `Process.Start` call).
   - The script puts that NemesIIS rule first and disables the other NemesIIS
     RAP rule. Restart `w3wp.exe` after RAP changes.
5. **Show current status** again until it reports **COMPLETE**.
6. **Quit**

Every apply path validates first. Answer `n` at the confirm prompt to leave
the tenant unchanged.

### Process group and host IDs

From IIS spans in Grail, copy `dt.process_group.id` and the host ID, or pass
them on the command line:

```bash
./configure-nemesiis-detection.py --context <dtctl-context> \
  --process-group-id PROCESS_GROUP-... \
  --host-id HOST-...
```

Without those IDs, status cannot confirm deep monitoring. Capture rules need
the host ID only if you opt into business-event capture.

## How you know you are done

**Show current status** prints **COMPLETE** or **INCOMPLETE**.

Required for complete detection settings:

- Network connection monitoring enabled (`reportedConnections=all`)
- IP masking disabled
- IIS process group set to `MONITORING_ON`
- Exactly one enabled NemesIIS RAP rule (Monitor or Block)

Optional (does not block **COMPLETE**):

- HTTP business-event capture rules
- `text/html` parsed as Text

If status is **INCOMPLETE**, follow the **What to do** list in the same
screen.

RAP blocking does not patch IIS. It does not stop a payload that only reads a
machine key through reflection.

## After the script

1. Restart the IIS application pool (`w3wp.exe`) if you changed RAP or OneAgent features.
2. Import the [dashboard](../dashboards/README.md).
3. Install the [custom alerts](../custom_alerts/README.md).

## Safety

Preview is mandatory. Scope deep monitoring and capture to the intended IIS
process group and host. HTTP body capture can include secrets and personal
data; obtain approval before you enable it. Record Settings object IDs from
apply output if you need an exact rollback.

The JSON files in this directory use portable placeholders, not customer
tokens.

## Reference (manual path)

The script is the supported customer path. These folders are the underlying
definitions if you need to inspect or roll back a setting by hand:

- [`process`](./process/) — IIS deep monitoring and optional body capture
- [`network`](./network/) — network connection monitoring and IP masking
- [`runtime_application_protection`](./runtime_application_protection/) —
  NemesIIS command-injection Monitor and Block rules
