#!/usr/bin/env python3
"""Interactive menu to enable NemesIIS network, process, and RAP configuration.

Preview is mandatory. Apply happens only after an explicit Y/n confirmation.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
NETWORK_DIR = ROOT / "network"
PROCESS_DIR = ROOT / "process"
RAP_DIR = ROOT / "runtime_application_protection"
NETWORK_SCRIPT = NETWORK_DIR / "configure-network-flows.py"
RAP_SCRIPT = RAP_DIR / "configure-runtime-application-protection.py"
RAP_MONITOR = RAP_DIR / "nemesiis-monitor-iis-command-injection.json"
RAP_BLOCK = RAP_DIR / "nemesiis-block-iis-command-injection.json"

RAP_SCHEMA = "builtin:appsec.attack-protection-advanced-config"
NETWORK_SCHEMA = "builtin:network-connection-monitoring"
IP_MASKING_SCHEMA = "builtin:preferences.ipaddressmasking"
PROCESS_MONITOR_SCHEMA = "builtin:process-group.monitoring.state"
BIZEVENT_INCOMING_SCHEMA = "builtin:bizevents.http.incoming"
CAPTURE_VARIANT_SCHEMA = "builtin:bizevents.http.capturing-variants"

RAP_MONITOR_NAME = "NemesIIS: monitor IIS command injection"
RAP_BLOCK_NAME = "NemesIIS: block IIS command injection"

PROCESS_CAPTURE_RULES = (
    ("nemesiis-body-capture.json", "NemesIIS cookieless URI candidate"),
    ("nemesiis-winsxs-body-capture.json", "NemesIIS WinSxS path candidate"),
    ("nemesiis-ua-cve-body-capture.json", "NemesIIS known CVE PoC UA candidate"),
    ("nemesiis-ua-go-body-capture.json", "NemesIIS known Go UA candidate"),
)

def compact_banner(*lines: str) -> str:
    width = max(len(line) for line in lines)
    edge = "+" + "-" * (width + 4) + "+"
    body = "\n".join(f"|  {line.ljust(width)}  |" for line in lines)
    return f"{edge}\n{body}\n{edge}"


BANNER = compact_banner(
    "NemesIIS (CVE-2026-142748)",
    "detection configuration",
)


def use_color() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def paint(text: str, code: str) -> str:
    if not use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def bold(text: str) -> str:
    return paint(text, "1")


def yellow(text: str) -> str:
    return paint(text, "33")


def green(text: str) -> str:
    return paint(text, "32")


def red(text: str) -> str:
    return paint(text, "31")


def title(text: str) -> None:
    print()
    print(bold(text), flush=True)


def error(message: str) -> None:
    print(red(message), file=sys.stderr, flush=True)


def dtctl_env() -> dict[str, str]:
    os.environ.setdefault("DTCTL_TOKEN_STORAGE", "file")
    return os.environ.copy()


def run_dtctl(arguments: list[str], context: str | None) -> subprocess.CompletedProcess[str]:
    command = ["dtctl"]
    if context:
        command.extend(["--context", context])
    command.extend(arguments)
    return subprocess.run(command, check=False, capture_output=True, text=True, env=dtctl_env())


def run_dtctl_interactive(arguments: list[str]) -> int:
    return subprocess.run(["dtctl", *arguments], check=False, env=dtctl_env()).returncode


def parse_result(output: str) -> Any:
    payload = json.loads(output)
    return payload.get("result", payload) if isinstance(payload, dict) else payload


def as_list(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        return [payload]
    return []


def get_settings(context: str | None, schema: str, scope: str | None = None) -> list[dict[str, Any]]:
    arguments = ["get", "settings", "--schema", schema, "-o", "json", "--plain"]
    if scope:
        arguments.extend(["--scope", scope])
    listed = run_dtctl(arguments, context)
    if listed.returncode != 0:
        raise RuntimeError((listed.stderr or listed.stdout).strip() or "dtctl get settings failed")
    if not listed.stdout.strip():
        return []
    return as_list(parse_result(listed.stdout))


def load_config() -> dict[str, Any]:
    viewed = run_dtctl(["config", "view", "-o", "json", "--plain"], None)
    if viewed.returncode != 0:
        raise RuntimeError((viewed.stderr or viewed.stdout).strip() or "dtctl config view failed")
    config = parse_result(viewed.stdout)
    if not isinstance(config, dict):
        raise RuntimeError("dtctl config view returned an unexpected payload.")
    return config


def list_known_contexts() -> list[dict[str, Any]]:
    listed = run_dtctl(["config", "get-contexts", "-o", "json", "--plain"], None)
    if listed.returncode != 0:
        raise RuntimeError((listed.stderr or listed.stdout).strip() or "dtctl config get-contexts failed")
    if not listed.stdout.strip():
        return []
    return as_list(parse_result(listed.stdout))


def load_context(context: str) -> tuple[str, str, str]:
    config = load_config()
    contexts = config.get("Contexts") or []
    selected = next((item for item in contexts if item.get("Name") == context), None)
    if selected is None:
        raise RuntimeError(f"dtctl context {context!r} was not found.")
    environment = str(selected["Context"]["Environment"]).rstrip("/")
    token_name = selected["Context"]["TokenRef"]
    token = next(
        (item.get("Token") for item in config.get("Tokens") or [] if item.get("Name") == token_name),
        None,
    )
    if not environment:
        raise RuntimeError("the dtctl context has no environment URL.")
    return str(context), environment, str(token) if token else ""


def prompt_context_identity() -> tuple[str, str] | None:
    name = prompt_value("Context name", None)
    environment = prompt_value("Environment URL (https://...apps.dynatrace.com)", None)
    if not name or not environment:
        error("Context name and environment URL are required.")
        return None
    return name, environment.rstrip("/")


def setup_oauth_context() -> str | None:
    title("Set up a dtctl context (OAuth)")
    identity = prompt_context_identity()
    if identity is None:
        return None
    name, environment = identity
    print("A browser window will open for Dynatrace OAuth login.")
    if not os.environ.get("DTCTL_TOKEN_STORAGE"):
        print("No system keyring on this host; OAuth tokens are stored in a local file.")
    code = run_dtctl_interactive(
        [
            "auth",
            "login",
            "--context",
            name,
            "--environment",
            environment,
            "--safety-level",
            "readwrite-all",
            "--token-name",
            f"{name}-oauth",
        ]
    )
    if code != 0:
        error("OAuth login failed.")
        return None
    print(green(f"Created OAuth context {name}."))
    return name


def setup_token_context() -> str | None:
    title("Set up a dtctl context (API token)")
    identity = prompt_context_identity()
    if identity is None:
        return None
    name, environment = identity
    try:
        token = getpass.getpass("API token (input hidden): ").strip()
    except EOFError:
        token = ""
    if not token:
        error("API token is required.")
        return None
    token_ref = f"{name}-token"
    credentials = run_dtctl(["config", "set-credentials", token_ref, "--token", token], None)
    if credentials.returncode != 0:
        error((credentials.stderr or credentials.stdout).strip() or "dtctl config set-credentials failed")
        return None
    created = run_dtctl(
        [
            "config",
            "set-context",
            name,
            "--environment",
            environment,
            "--token-ref",
            token_ref,
            "--safety-level",
            "readwrite-all",
        ],
        None,
    )
    if created.returncode != 0:
        error((created.stderr or created.stdout).strip() or "dtctl config set-context failed")
        return None
    print(green(f"Created token context {name} (token is not printed)."))
    return name


def setup_context() -> str | None:
    choice = choose(
        "Authentication for the new context",
        ["OAuth (browser login)", "API token", "Back"],
    )
    if choice in {None, 3}:
        return None
    if choice == 1:
        return setup_oauth_context()
    return setup_token_context()


def select_context(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    while True:
        known = list_known_contexts()
        options = []
        names: list[str] = []
        for item in known:
            name = str(item.get("Name") or "")
            if not name:
                continue
            environment = item.get("Environment") or ""
            current = " (current)" if item.get("Current") in {"*", True, "true"} else ""
            options.append(f"{name}  {environment}{current}")
            names.append(name)
        options.append("Set up a new context")
        options.append("Quit")
        choice = choose("Choose a dtctl context", options)
        if choice is None or choice == len(options):
            return None
        if choice == len(options) - 1:
            created = setup_context()
            if created:
                return created
            continue
        return names[choice - 1]


def dtctl_apply_resource(context: str | None, resource: dict[str, Any], dry_run: bool) -> None:
    payload = dict(resource)
    payload.pop("modificationInfo", None)
    payload.pop("modificationinfo", None)
    if "schemaId" in payload:
        payload["schemaid"] = payload.pop("schemaId")
    arguments = ["apply", "-f"]
    with tempfile.TemporaryDirectory(prefix="nemesiis-settings-") as directory:
        path = Path(directory) / "setting.json"
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        command = [*arguments, str(path)]
        if dry_run:
            command.append("--dry-run")
        command.extend(["--show-diff", "-o", "yaml", "--plain"])
        applied = run_dtctl(command, context)
        if applied.stdout:
            print(applied.stdout, end="")
        if applied.returncode != 0:
            raise RuntimeError((applied.stderr or applied.stdout).strip() or "dtctl apply failed")


def write_settings(
    context: str | None,
    token: str,
    environment: str,
    existing: dict[str, Any] | None,
    value: dict[str, Any],
    schema_id: str,
    dry_run: bool,
) -> None:
    if token:
        if existing:
            settings_request(
                environment,
                token,
                "PUT",
                f"/{existing['objectId']}",
                {"schemaVersion": existing.get("schemaVersion"), "value": value},
                validate_only=dry_run,
            )
            return
        settings_request(
            environment,
            token,
            "POST",
            "",
            [{"schemaId": schema_id, "scope": "environment", "value": value}],
            validate_only=dry_run,
        )
        return
    if existing:
        resource = dict(existing)
        resource["value"] = value
        dtctl_apply_resource(context, resource, dry_run)
        return
    dtctl_apply_resource(
        context,
        {"schemaId": schema_id, "scope": "environment", "value": value},
        dry_run,
    )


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
        raise RuntimeError(f"settings API {method} {path} returned {error.code}: {detail}") from error


def confirm(prompt: str, default_yes: bool = True) -> bool:
    suffix = "[Y/n]" if default_yes else "[y/N]"
    try:
        answer = input(f"{prompt} {suffix} ").strip().lower()
    except EOFError:
        return False
    if answer == "":
        return default_yes
    return answer in {"y", "yes"}


def prompt_value(label: str, current: str | None) -> str | None:
    if current:
        return current.strip()
    try:
        value = input(f"{label}: ").strip()
    except EOFError:
        return None
    return value or None


def print_banner_intro() -> None:
    print(bold(BANNER))
    print("Dynatrace settings for NemesIIS detection (network, process capture, RAP)")
    print()


def print_session(context_name: str) -> None:
    whoami = run_dtctl(["auth", "whoami", "--plain"], context_name)
    print(f"Context: {context_name}")
    if whoami.returncode == 0:
        print(whoami.stdout.rstrip())
    else:
        error((whoami.stderr or whoami.stdout).strip() or "dtctl auth whoami failed")


def run_script(script: Path, extra: list[str], context: str | None) -> int:
    command = [sys.executable, str(script)]
    if context:
        command.extend(["--context", context])
    command.extend(extra)
    print(yellow(" ".join(command)), flush=True)
    completed = subprocess.run(command, check=False, text=True)
    return completed.returncode


def choose(prompt: str, options: list[str]) -> int | None:
    title(prompt)
    for index, option in enumerate(options, start=1):
        print(f"{index}) {option}")
    try:
        raw = input("Select: ").strip()
    except EOFError:
        return None
    if not raw.isdigit():
        error("Enter a number from the list.")
        return None
    choice = int(raw)
    if choice < 1 or choice > len(options):
        error("Enter a number from the list.")
        return None
    return choice


def enable_network_flows(context: str | None) -> None:
    title("Enable network connection monitoring")
    print(yellow("Preview (dry-run)"))
    preview = run_script(NETWORK_SCRIPT, [], context)
    if preview != 0:
        error("Network flow preview failed.")
        return
    print(green("Preview succeeded."))
    if not confirm("Apply network connection monitoring"):
        print("Skipped apply.")
        return
    applied = run_script(NETWORK_SCRIPT, ["--apply"], context)
    if applied != 0:
        error("Network flow apply failed.")
        return
    print(green("Network connection monitoring applied."))


def disable_ip_masking(context: str | None) -> None:
    title("Disable IP masking")
    objects = get_settings(context, IP_MASKING_SCHEMA, "environment")
    existing = objects[0] if objects else None
    current_enabled = True
    if existing:
        current_enabled = bool(existing.get("value", {}).get("enabled", True))
    print(yellow("Preview"))
    print(f"Schema: {IP_MASKING_SCHEMA}")
    print(f"Current enabled: {current_enabled}")
    print("Target enabled: False")
    print("Previously captured spans stay masked. New OneAgent data can retain full client IPs.")
    if existing and current_enabled is False:
        print(green("IP masking is already disabled."))
        return
    if context is None:
        error("A dtctl context is required.")
        return
    _, environment, token = load_context(context)
    value = dict((existing or {}).get("value") or {})
    value["enabled"] = False
    write_settings(context, token, environment, existing, value, IP_MASKING_SCHEMA, dry_run=True)
    print(green("Validation succeeded."))
    if not confirm("Apply IP masking disablement"):
        print("Skipped apply.")
        return
    write_settings(context, token, environment, existing, value, IP_MASKING_SCHEMA, dry_run=False)
    print(green("IP masking disabled."))
    print("Previously captured spans stay masked.")


def network_menu(context: str | None) -> None:
    while True:
        choice = choose(
            "Network",
            [
                "Enable network connection monitoring",
                "Disable IP masking",
                "Both",
                "Back",
            ],
        )
        if choice in {None, 4}:
            return
        if choice == 1:
            enable_network_flows(context)
        elif choice == 2:
            disable_ip_masking(context)
        elif choice == 3:
            enable_network_flows(context)
            disable_ip_masking(context)


def monitoring_state(value: dict[str, Any]) -> str:
    return str(value.get("MonitoringState") or value.get("monitoringState") or "")


def process_duplicate(
    filename: str,
    rule_name: str | None,
    existing: list[dict[str, Any]],
) -> str | None:
    if filename == "iis-process-deep-monitoring.json":
        if any(monitoring_state(item.get("value") or {}) == "MONITORING_ON" for item in existing):
            return "process group already has MONITORING_ON"
        return None
    if filename == "iis-html-body-capture.json":
        for item in existing:
            value = item.get("value") or {}
            content = str(value.get("contentTypeValue") or "")
            parser = str(value.get("parser") or "")
            if content.lower().startswith("text/html") and parser.lower() == "text":
                return "text/html is already configured as Text"
        return None
    if any((item.get("value") or {}).get("ruleName") == rule_name for item in existing):
        return f"rule {rule_name!r} already exists"
    return None


def create_settings(
    context: str | None,
    definition: Path,
    schema: str,
    scope: str,
    validate_only: bool,
) -> subprocess.CompletedProcess[str]:
    arguments = [
        "create",
        "settings",
        "-f",
        str(definition),
        "--schema",
        schema,
        "--scope",
        scope,
        "-o",
        "json",
        "--plain",
    ]
    if validate_only:
        arguments.append("--validate-only")
    return run_dtctl(arguments, context)


def configure_process(context: str | None, process_group_id: str | None, host_id: str | None) -> tuple[str | None, str | None]:
    title("Process (IIS deep monitoring)")
    process_group_id = prompt_value("IIS process group ID (PROCESS_GROUP-...)", process_group_id)
    if not process_group_id:
        error("Process group ID is required for deep monitoring.")
        return process_group_id, host_id

    include_capture = confirm("Include optional HTTP business-event capture", default_yes=False)
    if include_capture:
        print("Capture needs .NET Business Events and Webserver Business Events in Dynatrace.")
        host_id = prompt_value("IIS host ID (HOST-...)", host_id)
        if not host_id:
            error("Host ID is required for business-event capture. Applying deep monitoring only.")
            include_capture = False

    steps: list[tuple[Path, str, str, str | None]] = [
        (
            PROCESS_DIR / "iis-process-deep-monitoring.json",
            PROCESS_MONITOR_SCHEMA,
            process_group_id,
            None,
        ),
    ]
    if include_capture and host_id:
        steps.extend(
            (PROCESS_DIR / filename, BIZEVENT_INCOMING_SCHEMA, host_id, name)
            for filename, name in PROCESS_CAPTURE_RULES
        )
        steps.append(
            (
                PROCESS_DIR / "iis-html-body-capture.json",
                CAPTURE_VARIANT_SCHEMA,
                "environment",
                None,
            )
        )

    planned: list[tuple[Path, str, str, str | None]] = []
    print(yellow("Preview"))
    for definition, schema, scope, rule_name in steps:
        existing = get_settings(context, schema, scope)
        skip = process_duplicate(definition.name, rule_name, existing)
        if skip:
            print(f"Skip {definition.name}: {skip}")
            continue
        validated = create_settings(context, definition, schema, scope, validate_only=True)
        print((validated.stdout or "").rstrip())
        if validated.returncode != 0:
            error((validated.stderr or "Validation failed.").strip())
            error(f"Stopped at {definition.name}.")
            return process_group_id, host_id
        print(green(f"Validation passed: {definition.name}"))
        planned.append((definition, schema, scope, rule_name))

    if not planned:
        print(green("All process settings already exist. Nothing to apply."))
        return process_group_id, host_id
    if not confirm("Apply missing process settings"):
        print("Skipped apply.")
        return process_group_id, host_id

    for definition, schema, scope, _rule_name in planned:
        applied = create_settings(context, definition, schema, scope, validate_only=False)
        print((applied.stdout or "").rstrip())
        if applied.returncode != 0:
            error((applied.stderr or "Apply failed.").strip())
            error(f"Stopped at {definition.name}.")
            return process_group_id, host_id
        created = as_list(parse_result(applied.stdout)) if applied.stdout.strip() else []
        object_id = created[0].get("objectId") or created[0].get("id") if created else None
        if object_id:
            print(green(f"Applied {definition.name}: {object_id}"))
        else:
            print(green(f"Applied {definition.name}"))
    return process_group_id, host_id


def nemesiis_rap_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        rule
        for rule in rules
        if str((rule.get("value") or {}).get("ruleName") or "").startswith("NemesIIS:")
    ]


def disable_other_rap_rule(context: str | None, keep_name: str) -> None:
    other_name = RAP_BLOCK_NAME if keep_name == RAP_MONITOR_NAME else RAP_MONITOR_NAME
    rules = get_settings(context, RAP_SCHEMA)
    other = next(
        (rule for rule in rules if (rule.get("value") or {}).get("ruleName") == other_name),
        None,
    )
    if other is None:
        print(f"No other NemesIIS RAP rule named {other_name!r}.")
        return
    value = dict(other.get("value") or {})
    if value.get("enabled") is False:
        print(f"{other_name} is already disabled.")
        return
    value["enabled"] = False
    if context is None:
        error("A dtctl context is required.")
        return
    _, environment, token = load_context(context)
    write_settings(context, token, environment, other, value, RAP_SCHEMA, dry_run=False)
    print(green(f"Disabled {other_name}."))


def configure_rap(context: str | None, mode: str) -> None:
    definition = RAP_MONITOR if mode == "monitor" else RAP_BLOCK
    keep_name = RAP_MONITOR_NAME if mode == "monitor" else RAP_BLOCK_NAME
    title(f"Runtime application protection ({mode})")
    print(yellow("Preview (dry-run)"))
    preview = run_script(RAP_SCRIPT, ["--definition", str(definition)], context)
    if preview != 0:
        error("RAP preview failed.")
        return
    print(green("Preview succeeded."))
    if not confirm(f"Apply RAP {mode} and disable the other NemesIIS RAP rule"):
        print("Skipped apply.")
        return
    applied = run_script(RAP_SCRIPT, ["--definition", str(definition), "--apply"], context)
    if applied != 0:
        error("RAP apply failed.")
        return
    disable_other_rap_rule(context, keep_name)
    print(green(f"RAP {mode} applied."))
    print("Restart w3wp.exe before expecting the new attack control to take effect.")


def rap_menu(context: str | None) -> None:
    while True:
        choice = choose(
            "Runtime application protection",
            ["Monitor", "Block", "Back"],
        )
        if choice in {None, 3}:
            return
        configure_rap(context, "monitor" if choice == 1 else "block")


def check_item(ok: bool, name: str, detail: str, optional: bool = False) -> tuple[bool, str]:
    if ok:
        mark = green("OK")
    elif optional:
        mark = yellow("OPTIONAL")
    else:
        mark = yellow("MISSING")
    return ok, f"[{mark}] {name}: {detail}"


def show_status(context: str | None, process_group_id: str | None, host_id: str | None) -> None:
    title("Current status")
    lines: list[str] = []
    missing: list[str] = []

    def add(ok: bool, name: str, detail: str, how: str | None = None, optional: bool = False) -> None:
        item_ok, line = check_item(ok, name, detail, optional=optional)
        lines.append(line)
        if not item_ok and not optional:
            missing.append(how or f"{name}: {detail}")

    try:
        flows = get_settings(context, NETWORK_SCHEMA, "environment")
        value = (flows[0].get("value") or {}) if flows else {}
        ok = bool(value.get("enabled")) and str(value.get("reportedConnections")) == "all"
        add(
            ok,
            "Network connection monitoring",
            f"enabled={value.get('enabled')} reported={value.get('reportedConnections')}"
            if flows
            else "no environment object",
            "Enable network connection monitoring (Network menu).",
        )
    except RuntimeError as exc:
        add(False, "Network connection monitoring", str(exc), "Enable network connection monitoring (Network menu).")

    try:
        masking = get_settings(context, IP_MASKING_SCHEMA, "environment")
        enabled = True if not masking else bool((masking[0].get("value") or {}).get("enabled", True))
        add(
            not enabled,
            "IP masking disabled",
            "masking is off" if not enabled else "masking is still on (default is on)",
            "Disable IP masking (Network menu).",
        )
    except RuntimeError as exc:
        add(False, "IP masking disabled", str(exc), "Disable IP masking (Network menu).")

    if process_group_id:
        try:
            monitoring = get_settings(context, PROCESS_MONITOR_SCHEMA, process_group_id)
            on = any(monitoring_state(item.get("value") or {}) == "MONITORING_ON" for item in monitoring)
            add(
                on,
                "IIS process deep monitoring",
                f"{process_group_id} MONITORING_ON" if on else f"{process_group_id} is not MONITORING_ON",
                "Apply Process (IIS deep monitoring).",
            )
        except RuntimeError as exc:
            add(False, "IIS process deep monitoring", str(exc), "Apply Process (IIS deep monitoring).")
    else:
        add(
            False,
            "IIS process deep monitoring",
            "process group ID not provided",
            "Open Process and enter the IIS PROCESS_GROUP- id (or pass --process-group-id).",
        )

    capture_names = [name for _file, name in PROCESS_CAPTURE_RULES]
    if host_id:
        try:
            incoming = get_settings(context, BIZEVENT_INCOMING_SCHEMA, host_id)
            present = {
                (item.get("value") or {}).get("ruleName")
                for item in incoming
                if (item.get("value") or {}).get("ruleName")
            }
            absent = [name for name in capture_names if name not in present]
            add(
                not absent,
                "HTTP business-event capture",
                "all four NemesIIS rules present" if not absent else f"not fully configured ({', '.join(absent)})",
                optional=True,
            )
        except RuntimeError as exc:
            add(False, "HTTP business-event capture", str(exc), optional=True)
    else:
        add(
            False,
            "HTTP business-event capture",
            "skipped unless you enter a HOST- id under Process",
            optional=True,
        )

    try:
        variants = get_settings(context, CAPTURE_VARIANT_SCHEMA, "environment")
        html_text = any(
            str((item.get("value") or {}).get("contentTypeValue") or "").lower().startswith("text/html")
            and str((item.get("value") or {}).get("parser") or "").lower() == "text"
            for item in variants
        )
        add(
            html_text,
            "text/html body parser",
            "text/html is Text" if html_text else "not configured (needed only for body capture)",
            optional=True,
        )
    except RuntimeError as exc:
        add(False, "text/html body parser", str(exc), optional=True)

    try:
        rules = nemesiis_rap_rules(get_settings(context, RAP_SCHEMA))
        enabled = [
            rule
            for rule in rules
            if (rule.get("value") or {}).get("enabled") is True
        ]
        if not enabled:
            add(
                False,
                "Runtime application protection",
                "no enabled NemesIIS RAP rule",
                "Apply RAP Monitor or Block.",
            )
        elif len(enabled) > 1:
            names = ", ".join(str((rule.get("value") or {}).get("ruleName")) for rule in enabled)
            add(
                False,
                "Runtime application protection",
                f"more than one enabled ({names}); first match wins",
                "Apply one RAP mode so the other NemesIIS RAP rule is disabled.",
            )
        else:
            value = enabled[0].get("value") or {}
            add(
                True,
                "Runtime application protection",
                f"{value.get('ruleName')} "
                f"{(value.get('attackHandling') or {}).get('blockingStrategy')}",
            )
    except RuntimeError as exc:
        add(False, "Runtime application protection", str(exc), "Apply RAP Monitor or Block.")

    if missing:
        print(yellow("Detection configuration: INCOMPLETE"))
        print(f"{len(missing)} required item(s) missing.")
    else:
        print(green("Detection configuration: COMPLETE"))
        print("Required settings are in place. HTTP business-event capture is optional.")
    print()
    for line in lines:
        print(line)
    if missing:
        print()
        print(bold("What to do"))
        for index, item in enumerate(missing, start=1):
            print(f"{index}. {item}")
    print()
    print("Business-event capture is optional. If you use it, enable .NET Business Events")
    print("and Webserver Business Events in Dynatrace. After RAP changes, restart w3wp.exe.")


def main() -> int:
    try:
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)
    except (AttributeError, OSError):
        pass

    parser = argparse.ArgumentParser(
        description="Interactive menu to enable NemesIIS detection configuration (network, process capture, RAP)."
    )
    parser.add_argument(
        "--context",
        help="dtctl context (if omitted, choose from known contexts or set one up with OAuth or an API token)",
    )
    parser.add_argument("--process-group-id", help="IIS process group ID for process configuration")
    parser.add_argument("--host-id", help="IIS host ID for process capture rules")
    args = parser.parse_args()

    if shutil.which("dtctl") is None:
        error("dtctl is not installed or is not on PATH.")
        return 2
    dtctl_env()

    print_banner_intro()
    try:
        context_name = select_context(args.context)
        if context_name is None:
            return 0
        load_context(context_name)
    except RuntimeError as exc:
        error(str(exc))
        return 2
    except KeyboardInterrupt:
        print()
        return 130

    print_session(context_name)
    process_group_id = args.process_group_id
    host_id = args.host_id

    while True:
        choice = choose(
            "NemesIIS detection configuration",
            [
                "Network",
                "Process (IIS deep monitoring; optional body capture)",
                "Runtime application protection",
                "Show current status",
                "Quit",
            ],
        )
        if choice in {None, 5}:
            return 0
        try:
            if choice == 1:
                network_menu(context_name)
            elif choice == 2:
                process_group_id, host_id = configure_process(
                    context_name, process_group_id, host_id
                )
            elif choice == 3:
                rap_menu(context_name)
            elif choice == 4:
                show_status(context_name, process_group_id, host_id)
        except RuntimeError as exc:
            error(str(exc))
        except KeyboardInterrupt:
            print()
            return 130


if __name__ == "__main__":
    raise SystemExit(main())
