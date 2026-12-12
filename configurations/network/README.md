# NemesIIS OneAgent network flows

This configuration enables detailed OneAgent network connection monitoring at
environment scope:

- all successful and failed connections (`reportedConnections: all`)
- private and public peers (`ipFilterMode: all`)
- one-minute aggregation
- up to 1,000 reported flow records per host per minute
- the legacy, non-Grail connection monitor remains disabled

OneAgent 1.337 or later is required. The resulting generic events are written to
the `default_network_flows` Grail bucket.

## Apply automatically

Prerequisites:

1. Install `dtctl`.
2. Authenticate a context with permission to read and write Settings 2.0.
3. Ensure OneAgent 1.337+ is installed on the IIS hosts.

Preview the exact change:

```bash
./configure-network-flows.py --context <dtctl-context>
```

Apply it after the mandatory successful preview:

```bash
./configure-network-flows.py --context <dtctl-context> --apply
```

The script is idempotent: it updates the environment-scoped object if one
already exists and creates it otherwise. Use `--rate-limit` to tune the maximum
number of records per host per minute. For example:

```bash
./configure-network-flows.py --context <dtctl-context> --rate-limit 500 --apply
```

`network-connection-monitoring.yaml` is also provided as a declarative
reference. Prefer the script for repeated deployments because it discovers and
updates the existing object ID.

## Validate

Allow up to 15 minutes after enabling the setting, then run:

```dql
fetch events, bucket:{"default_network_flows"}, from:now()-1h
| fields flow.start, flow.end, dt.smartscape.host,
    dt.smartscape.process,
    network_flow.source.address, network_flow.destination.address,
    network_flow.destination.port, network_flow.network.transport,
    network_flow.bytes.rx, network_flow.bytes.tx
| sort flow.end desc
| limit 100
```

For NemesIIS hunting, investigate unexpected IIS worker-process connections to
internet endpoints, cloud metadata addresses such as `169.254.169.254`, and
unusual destination ports. Flow data can show peers, ports, direction, volume,
and connection health. It does not expose URLs, commands, packet payloads,
in-memory shellcode, DLL loads, registry changes, scheduled tasks, WMI activity,
or prove that an HTTP 200 response used forged authentication.

## Roll back

The safest rollback is to restore the values captured before deployment. If
there was no prior object, set `enabled: false` through **Settings → Collect and
capture → Infrastructure → Network connection monitoring** or remove the
environment-scoped settings object.

## Volume and privacy

`reportedConnections: all` increases Grail event volume and records public and
private peer addresses. The 1,000-record per-host-per-minute rate limit is a
safety cap, not a guarantee that every connection is retained. Tune it for the
host's connection rate, data-retention policy, licensing model, and privacy
requirements. Host- or host-group-scoped settings can override this
environment-level configuration.
