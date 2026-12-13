#!/usr/bin/env python3
"""Place the NemesIIS IIS command-injection block rule first and apply it.

Dry-run is the default. Monitoring rules are ordered: the first matching rule
wins, so this rule is inserted at the front.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


SCHEMA_ID = "builtin:appsec.attack-protection-advanced-config"
DEFAULT_DEFINITION = Path(__file__).with_name("nemesiis-block-iis-command-injection.json")


def run_dtctl(arguments: list[str], context: str | None) -> subprocess.CompletedProcess[str]:
    command = ["dtctl"]
    if context:
        command.extend(["--context", context])
    command.extend(arguments)
    return subprocess.run(command, check=False, capture_output=True, text=True)


def parse_result(output: str) -> Any:
    payload = json.loads(output)
    return payload.get("result", payload) if isinstance(payload, dict) else payload


def load_context(context: str | None) -> tuple[str, str | None]:
    viewed = run_dtctl(["config", "view", "-o", "json", "--plain"], context)
    if viewed.returncode != 0:
        raise SystemExit(viewed.stderr or viewed.stdout)
    config = parse_result(viewed.stdout)
    current = context or config.get("CurrentContext")
    contexts = config.get("Contexts") or []
    selected = next((item for item in contexts if item.get("Name") == current), None)
    if selected is None:
        raise SystemExit(f"Error: dtctl context {current!r} was not found.")
    environment = str(selected["Context"]["Environment"]).rstrip("/")
    token_name = selected["Context"]["TokenRef"]
    token = next(
        (item.get("Token") for item in config.get("Tokens") or [] if item.get("Name") == token_name),
        None,
    )
    if not environment:
        raise SystemExit("Error: the dtctl context has no environment URL.")
    return environment, str(token) if token else None


def apply_with_dtctl(context: str | None, resource: dict[str, Any], dry_run: bool) -> None:
    payload = dict(resource)
    payload.pop("modificationInfo", None)
    payload.pop("modificationinfo", None)
    if "schemaId" in payload:
        payload["schemaid"] = payload.pop("schemaId")
    with tempfile.TemporaryDirectory(prefix="nemesiis-rap-") as directory:
        path = Path(directory) / "rule.json"
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        command = ["apply", "-f", str(path)]
        if dry_run:
            command.append("--dry-run")
        command.extend(["--show-diff", "-o", "yaml", "--plain"])
        applied = run_dtctl(command, context)
        print(applied.stdout, end="")
        if applied.returncode != 0:
            raise SystemExit(applied.stderr or applied.stdout)


def settings_request(
    environment: str,
    token: str,
    method: str,
    path: str,
    body: Any | None = None,
    validate_only: bool = False,
) -> tuple[int, Any]:
    query = "?validateOnly=true" if validate_only else ""
    url = f"{environment}/platform/classic/environment-api/v2/settings/objects{path}{query}"
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Api-Token {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request) as response:
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise SystemExit(f"Error: settings API {method} {path} returned {error.code}: {detail}") from error


def list_rules(context: str | None) -> list[dict[str, Any]]:
    listed = run_dtctl(
        ["get", "settings", "--schema", SCHEMA_ID, "-o", "json", "--plain"],
        context,
    )
    if listed.returncode != 0:
        raise SystemExit(listed.stderr or listed.stdout)
    rules = parse_result(listed.stdout)
    if not isinstance(rules, list):
        raise SystemExit("Error: expected a list of monitoring rules.")
    return [rule for rule in rules if isinstance(rule, dict)]


def load_definition(path: Path) -> tuple[str, str, dict[str, Any], str]:
    document = json.loads(path.read_text(encoding="utf-8"))
    value = document["value"]
    rule_name = value.get("ruleName")
    external_id = document.get("externalId")
    schema_version = document.get("schemaVersion")
    if not rule_name or not external_id:
        raise SystemExit(f"Error: {path.name} must set value.ruleName and externalId.")
    return str(rule_name), str(external_id), value, str(schema_version)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Block command injection in IIS worker processes. Dry-run is the default."
    )
    parser.add_argument("--context", help="dtctl context (defaults to the active context)")
    parser.add_argument(
        "--definition",
        type=Path,
        default=DEFAULT_DEFINITION,
        help="Settings object JSON (defaults to the IIS command-injection block rule)",
    )
    parser.add_argument("--apply", action="store_true", help="Apply after a successful validation")
    args = parser.parse_args()

    if shutil.which("dtctl") is None:
        print("Error: dtctl is not installed or is not on PATH.", file=sys.stderr)
        return 2

    rule_name, external_id, value, file_schema_version = load_definition(args.definition)
    strategy = value["attackHandling"]["blockingStrategy"]
    rules = list_rules(args.context)
    existing = next(
        (rule for rule in rules if rule.get("value", {}).get("ruleName") == rule_name),
        None,
    )
    environment, token = load_context(args.context)
    schema_version = (existing or {}).get("schemaVersion") or file_schema_version

    print(f"Rule: {rule_name}")
    print("Attack type: CMD_INJECTION")
    print(f"Attack control: {strategy}")
    print("Scope: process.executable.name == w3wp.exe")
    print(f"Position: first of {len(rules)} monitoring rule(s)")
    print("Action:", "update" if existing else "create")

    if existing:
        payload: Any = {
            "schemaVersion": schema_version,
            "value": value,
            "insertAfter": "",
        }
        dtctl_resource = dict(existing)
        dtctl_resource["value"] = value
        dtctl_resource["insertAfter"] = ""
    else:
        payload = [
            {
                "schemaId": SCHEMA_ID,
                "schemaVersion": schema_version,
                "scope": "environment",
                "externalId": external_id,
                "insertAfter": "",
                "value": value,
            }
        ]
        dtctl_resource = payload[0]

    if token:
        if existing:
            settings_request(
                environment,
                token,
                "PUT",
                f"/{existing['objectId']}",
                payload,
                validate_only=True,
            )
        else:
            settings_request(environment, token, "POST", "", payload, validate_only=True)
    else:
        apply_with_dtctl(args.context, dtctl_resource, dry_run=True)

    print("Validation succeeded.")
    if not args.apply:
        print("Dry-run only. Re-run with --apply to deploy.")
        return 0

    if token:
        if existing:
            settings_request(
                environment,
                token,
                "PUT",
                f"/{existing['objectId']}",
                payload,
                validate_only=False,
            )
        else:
            settings_request(environment, token, "POST", "", payload, validate_only=False)
    else:
        apply_with_dtctl(args.context, dtctl_resource, dry_run=False)

    applied = list_rules(args.context)
    match = next(
        (rule for rule in applied if rule.get("value", {}).get("ruleName") == rule_name),
        None,
    )
    if match is None:
        raise SystemExit("Error: the rule was not found after apply.")
    position = next(
        index
        for index, rule in enumerate(applied)
        if rule.get("value", {}).get("ruleName") == rule_name
    )
    live_strategy = match["value"]["attackHandling"]["blockingStrategy"]
    print(f"Applied object {match['objectId']}")
    print(f"Confirmed position {position + 1} of {len(applied)} with attack control {live_strategy}.")
    print("Restart w3wp.exe before expecting the new attack control to take effect.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
