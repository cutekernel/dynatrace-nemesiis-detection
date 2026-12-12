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
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


SCHEMA_ID = "builtin:appsec.attack-protection-advanced-config"
RULE_NAME = "NemesIIS: block IIS command injection"
EXTERNAL_ID = "nemesiis-block-iis-command-injection"
DEFINITION = Path(__file__).with_name("nemesiis-block-iis-command-injection.json")


def run_dtctl(arguments: list[str], context: str | None) -> subprocess.CompletedProcess[str]:
    command = ["dtctl"]
    if context:
        command.extend(["--context", context])
    command.extend(arguments)
    return subprocess.run(command, check=False, capture_output=True, text=True)


def parse_result(output: str) -> Any:
    payload = json.loads(output)
    return payload.get("result", payload) if isinstance(payload, dict) else payload


def load_context(context: str | None) -> tuple[str, str]:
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
    if not environment or not token:
        raise SystemExit("Error: the dtctl context has no environment URL or token.")
    return environment, str(token)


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


def rule_value() -> dict[str, Any]:
    document = json.loads(DEFINITION.read_text(encoding="utf-8"))
    value = document["value"]
    if value.get("ruleName") != RULE_NAME:
        raise SystemExit(f"Error: {DEFINITION.name} ruleName must be {RULE_NAME!r}.")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Block command injection in IIS worker processes. Dry-run is the default."
    )
    parser.add_argument("--context", help="dtctl context (defaults to the active context)")
    parser.add_argument("--apply", action="store_true", help="Apply after a successful validation")
    args = parser.parse_args()

    if shutil.which("dtctl") is None:
        print("Error: dtctl is not installed or is not on PATH.", file=sys.stderr)
        return 2

    value = rule_value()
    rules = list_rules(args.context)
    existing = next(
        (rule for rule in rules if rule.get("value", {}).get("ruleName") == RULE_NAME),
        None,
    )
    environment, token = load_context(args.context)
    schema_version = (existing or {}).get("schemaVersion") or json.loads(
        DEFINITION.read_text(encoding="utf-8")
    )["schemaVersion"]

    print(f"Rule: {RULE_NAME}")
    print("Attack type: CMD_INJECTION")
    print("Attack control: BLOCK")
    print("Scope: process.executable.name == w3wp.exe")
    print(f"Position: first of {len(rules)} monitoring rule(s)")
    print("Action:", "update" if existing else "create")

    if existing:
        payload: Any = {
            "schemaVersion": schema_version,
            "value": value,
            "insertAfter": "",
        }
        settings_request(
            environment,
            token,
            "PUT",
            f"/{existing['objectId']}",
            payload,
            validate_only=True,
        )
    else:
        payload = [
            {
                "schemaId": SCHEMA_ID,
                "schemaVersion": schema_version,
                "scope": "environment",
                "externalId": EXTERNAL_ID,
                "insertAfter": "",
                "value": value,
            }
        ]
        settings_request(environment, token, "POST", "", payload, validate_only=True)

    print("Validation succeeded.")
    if not args.apply:
        print("Dry-run only. Re-run with --apply to deploy.")
        return 0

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

    applied = list_rules(args.context)
    match = next(
        (rule for rule in applied if rule.get("value", {}).get("ruleName") == RULE_NAME),
        None,
    )
    if match is None:
        raise SystemExit("Error: the rule was not found after apply.")
    position = next(
        index
        for index, rule in enumerate(applied)
        if rule.get("value", {}).get("ruleName") == RULE_NAME
    )
    strategy = match["value"]["attackHandling"]["blockingStrategy"]
    print(f"Applied object {match['objectId']}")
    print(f"Confirmed position {position + 1} of {len(applied)} with attack control {strategy}.")
    print("Restart w3wp.exe before expecting new attacks to be blocked.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
