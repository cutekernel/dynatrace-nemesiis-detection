#!/usr/bin/env python3
"""Idempotently configure detailed OneAgent network connection monitoring."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


SCHEMA_ID = "builtin:network-connection-monitoring"


def run_dtctl(arguments: list[str], context: str | None = None) -> subprocess.CompletedProcess[str]:
    command = ["dtctl"]
    if context:
        command.extend(["--context", context])
    command.extend(arguments)
    return subprocess.run(command, check=False, capture_output=True, text=True)


def parse_result(output: str) -> Any:
    payload = json.loads(output)
    return payload.get("result", payload) if isinstance(payload, dict) else payload


def setting_scope(setting: dict[str, Any]) -> str:
    scope = str(setting.get("scope", "")).lower()
    return "environment" if scope in {"", "tenant"} else scope


def build_resource(
    existing: dict[str, Any] | None,
    scope: str,
    interval: int,
    rate_limit: int,
) -> dict[str, Any]:
    resource = dict(existing or {})
    resource.pop("modificationinfo", None)
    resource["schemaid"] = resource.pop("schemaId", resource.get("schemaid", SCHEMA_ID))
    resource["scope"] = scope
    resource["value"] = {
        "enabled": True,
        "enabledClassic": False,
        "reportedConnections": "all",
        "ipFilterMode": "all",
        "aggregation": {
            "interval": interval,
            "rateLimit": rate_limit,
        },
    }
    return resource


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Configure detailed OneAgent network flows. Dry-run is the default."
    )
    parser.add_argument("--context", help="dtctl context (defaults to the active context)")
    parser.add_argument("--scope", default="environment", help="Settings scope (default: environment)")
    parser.add_argument(
        "--aggregation-interval",
        type=int,
        choices=range(1, 11),
        default=1,
        metavar="1-10",
        help="Aggregation interval in minutes (default: 1)",
    )
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=1000,
        help="Maximum flow records per host per minute (default: 1000)",
    )
    parser.add_argument("--apply", action="store_true", help="Apply after a successful dry-run")
    args = parser.parse_args()

    if args.rate_limit < 1 or args.rate_limit > 4_294_967_295:
        parser.error("--rate-limit must be between 1 and 4294967295")
    if shutil.which("dtctl") is None:
        print("Error: dtctl is not installed or is not on PATH.", file=sys.stderr)
        return 2

    current = run_dtctl(
        ["get", "settings", "--schema", SCHEMA_ID, "-o", "json", "--plain"],
        args.context,
    )
    if current.returncode != 0:
        print(current.stderr or current.stdout, file=sys.stderr, end="")
        return current.returncode

    try:
        settings = parse_result(current.stdout)
    except json.JSONDecodeError as error:
        print(f"Error: could not parse dtctl output: {error}", file=sys.stderr)
        return 2

    normalized_scope = args.scope.lower()
    existing = next(
        (
            setting
            for setting in settings
            if isinstance(setting, dict) and setting_scope(setting) == normalized_scope
        ),
        None,
    )
    resource = build_resource(existing, args.scope, args.aggregation_interval, args.rate_limit)

    with tempfile.TemporaryDirectory(prefix="nemesiis-network-flows-") as directory:
        resource_file = Path(directory) / "network-connection-monitoring.json"
        resource_file.write_text(json.dumps(resource, indent=2) + "\n", encoding="utf-8")

        dry_run = run_dtctl(
            ["apply", "-f", str(resource_file), "--dry-run", "--show-diff", "-o", "yaml", "--plain"],
            args.context,
        )
        print(dry_run.stdout, end="")
        if dry_run.returncode != 0:
            print(dry_run.stderr, file=sys.stderr, end="")
            return dry_run.returncode
        if not args.apply:
            print("Dry-run only. Re-run with --apply to deploy.")
            return 0

        applied = run_dtctl(
            ["apply", "-f", str(resource_file), "--show-diff", "-o", "yaml", "--plain"],
            args.context,
        )
        print(applied.stdout, end="")
        if applied.returncode != 0:
            print(applied.stderr, file=sys.stderr, end="")
            return applied.returncode

    print("Detailed OneAgent network connection monitoring is configured.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
