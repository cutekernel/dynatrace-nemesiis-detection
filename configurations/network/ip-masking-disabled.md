# Dynatrace IP Masking Disabled

## Change record

- **Setting path:** **Collect and capture > Data privacy > IP masking**
- **Changed:** December 11, 2026 at 11:55 PM (UTC-8)
- **Scope:** Environment
- **Settings schema:** `builtin:preferences.ipaddressmasking`

## Previous state

The environment had no saved override for this schema and therefore used its defaults:

```json
{
  "enabled": true,
  "type": "all"
}
```

This masked all end-user IP addresses captured by OneAgent. For IPv4 addresses, Dynatrace replaced the final octet with zero.

## Change made

IP masking was disabled at environment scope through the Dynatrace Settings API:

```json
{
  "schemaId": "builtin:preferences.ipaddressmasking",
  "scope": "environment",
  "value": {
    "enabled": false
  }
}
```

The saved setting was read back from the API and confirmed as `enabled=false`.

## Data impact

- Previously captured spans remain masked; this change does not restore their original client IP addresses.
- Newly captured OneAgent data should retain complete client IP addresses after the setting propagates.
- No other Dynatrace settings were changed.
