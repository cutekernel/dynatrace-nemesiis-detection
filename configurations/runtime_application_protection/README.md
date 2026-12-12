# NemesIIS Runtime Application Protection

This configuration blocks command injection in IIS worker processes. It is the
Runtime Application Protection control for the `Process.Start` call NemesIIS
makes with the attacker-controlled `X-C` header.

The rule is:

- attack type `CMD_INJECTION`
- attack control `BLOCK`
- resource attribute `process.executable.name` equals `w3wp.exe`
- ordered first

Monitoring rules are ordered, and the first matching rule wins. An unconditional
command-injection rule set to **Monitor** would otherwise hide this block rule.
The script inserts this rule at the front and leaves every other rule unchanged.
Global Java, Go, and .NET attack control stays at its current value.

Blocking throws an exception in the attacking request before the OS command
runs. It does not patch the IIS vulnerability, and it does not stop a payload
that only reads a machine key through reflection. Dynatrace documents .NET
support for 64-bit processes. Confirm the next finding action is **Blocked**.

Runtime Application Protection must already be enabled, and .NET deep monitoring
must be on. Changing the rule takes effect after `w3wp.exe` restarts.

## Apply

Prerequisites:

1. Install `dtctl`.
2. Authenticate a context with permission to read and write Settings 2.0.
3. Enable Runtime Application Protection and .NET deep monitoring.

Preview the change:

```bash
./configure-runtime-application-protection.py --context <dtctl-context>
```

Apply it after validation succeeds:

```bash
./configure-runtime-application-protection.py --context <dtctl-context> --apply
```

The script is idempotent. It updates the rule named
`NemesIIS: block IIS command injection` when that rule already exists.

`nemesiis-block-iis-command-injection.json` is the declarative rule.
`insertAfter` is an empty string so the Settings API places the object first.

## Validate

After the IIS worker restarts, a new command-injection finding on `w3wp.exe`
should use action `Blocked`:

```dql
fetch security.events, from:now()-1h
| filter event.type == "DETECTION_FINDING"
    and finding.type == "CMD injection"
    and process.executable.name == "w3wp.exe"
| fields timestamp, finding.action, finding.type, host.name, iis.app_pool.name
| sort timestamp desc
```

## Roll back

Disable the rule in **Settings → Analyze and alert → Application security →
Application protection → Monitoring rules**, or set its attack control back to
**Monitor**. Restart `w3wp.exe` after the rollback.
