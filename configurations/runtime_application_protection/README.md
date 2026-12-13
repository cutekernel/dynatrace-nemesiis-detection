# NemesIIS Runtime Application Protection

This configuration blocks command injection in IIS worker processes. It is the
Runtime Application Protection control for the `Process.Start` call NemesIIS
makes with the attacker-controlled `X-C` header.

Two dedicated rules exist. Use one at a time. Both are:

- attack type `CMD_INJECTION`
- resource attribute `process.executable.name` equals `w3wp.exe`
- ordered first

| File | Attack control | Finding action |
| --- | --- | --- |
| `nemesiis-block-iis-command-injection.json` | `BLOCK` | **Blocked** |
| `nemesiis-monitor-iis-command-injection.json` | `MONITOR` | **Monitor** |

Monitoring rules are ordered, and the first matching rule wins. Apply only one
NemesIIS rule, or keep the intended control first. The script inserts the
selected rule at the front and leaves every other rule unchanged. Global Java,
Go, and .NET attack control stays at its current value.

Blocking throws an exception in the attacking request before the OS command
runs. Monitoring records the attack and lets the command run. Neither patches
the IIS vulnerability, and neither stops a payload that only reads a machine
key through reflection. Dynatrace documents .NET support for 64-bit processes.
Confirm the next finding action matches the rule you applied.

Runtime Application Protection must already be enabled, and .NET deep monitoring
must be on. Changing the rule takes effect after `w3wp.exe` restarts.

## Apply

Prerequisites:

1. Install `dtctl`.
2. Authenticate a context with permission to read and write Settings 2.0.
3. Enable Runtime Application Protection and .NET deep monitoring.

Preview the change. The default definition is the block rule:

```bash
./configure-runtime-application-protection.py --context <dtctl-context>
```

Apply block after validation succeeds:

```bash
./configure-runtime-application-protection.py --context <dtctl-context> --apply
```

Apply monitor instead:

```bash
./configure-runtime-application-protection.py --context <dtctl-context> \
  --definition nemesiis-monitor-iis-command-injection.json --apply
```

The script is idempotent. It updates the selected rule by `ruleName` when that
rule already exists.

`insertAfter` is an empty string so the Settings API places the object first.

## Validate

After the IIS worker restarts, a new command-injection finding on `w3wp.exe`
should use action `Blocked` or `Monitor`, matching the applied rule:

```dql
fetch security.events, from:now()-1h
| filter event.type == "DETECTION_FINDING"
    and finding.type == "CMD injection"
    and process.executable.name == "w3wp.exe"
| fields timestamp, finding.action, finding.type, host.name, iis.app_pool.name
| sort timestamp desc
```

## Roll back

Disable the applied rule in **Settings → Analyze and alert → Application
security → Application protection → Monitoring rules**. To leave RAP on without
blocking, apply the monitor definition. Restart `w3wp.exe` after the change.
