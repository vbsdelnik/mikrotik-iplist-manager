#!/usr/bin/env python3

"""Build and deploy IPv4 destination lists to RouterOS."""

import argparse
import base64
from collections import Counter
from contextlib import closing, contextmanager, nullcontext
import fcntl
from hashlib import sha256
import http.client
from ipaddress import IPv4Network, collapse_addresses
import json
from pathlib import Path
import re
import shlex
import ssl
import sys
from tempfile import NamedTemporaryFile
import tomllib
from urllib.parse import urlencode, urlsplit

from run_log import RunLog

IPLIST_URL = "https://iplist.opencck.org/"
LIST_NAME = "iplist-vpn"
MANAGED_COMMENT = "iplist-manager"
IP_LIST_PATH = Path("json/ip-list.json")
DEPLOY_PLAN_PATH = Path("json/deploy.json")
APPLY_LOG_DIR = Path("logs")
RUN_LOG_DIR = Path("logs/runs")
IP_LIST_KIND = "ip-list"
DEPLOY_PLAN_KIND = "deployment-plan"
CREATE_IP_LIST = (
    f"Run ./iplist_manager.py get ai youtube to create {IP_LIST_PATH}, "
    "or use check --input FILE to select an existing IP list."
)
CREATE_PLAN = f"Run ./iplist_manager.py --config config.toml check to create {DEPLOY_PLAN_PATH}."
SELECT_PLAN = f"{CREATE_PLAN[:-1]}, or use apply --input FILE to select an existing deployment plan."
ROUTER_LIST_PATH = "/rest/ip/firewall/address-list"
ROUTER_LIST_FIELDS = ".id,list,address,comment,disabled,dynamic"
CATEGORY = re.compile(r"[a-zA-Z0-9_-]+")
EXPORT_HEADER = re.compile(
    r'/ip firewall address-list remove \[find list="[a-zA-Z0-9_-]+_cidr4" dynamic=no\];?'
)
MAX_RESPONSE_BYTES = 16 * 1024 * 1024


class ManagerError(Exception):
    """An input or service error that can be shown at the command line."""


def parse_export(text):
    """Read address data from the IPList MikroTik format."""
    networks = {}
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line or line in {":delay 5s", "/ip firewall address-list"}:
            continue
        if EXPORT_HEADER.fullmatch(line):
            continue
        try:
            verb, *arguments = shlex.split(line.removesuffix(";"))
            fields = dict(argument.split("=", 1) for argument in arguments)
            name = fields["list"]
            category = name.removesuffix("_cidr4")
            if (
                verb != "add"
                or len(fields) != len(arguments)
                or not fields.keys() <= {"list", "address", "comment"}
                or category == name
                or not CATEGORY.fullmatch(category)
            ):
                raise ValueError
            network = IPv4Network(fields["address"])
        except (ValueError, KeyError) as error:
            raise ManagerError(f"Invalid MikroTik export at line {number}") from error
        networks.setdefault(category, []).append(network)
    if not networks:
        raise ManagerError("MikroTik export contains no IPv4 entries")
    return networks


def parse_catalog(text):
    names = {line.strip() for line in text.splitlines() if line.strip()}
    if not names or any(not CATEGORY.fullmatch(name) for name in names):
        raise ManagerError("IPList returned an empty or invalid IPv4 category catalog")
    return sorted(names)


def address_spans(networks):
    spans = []
    for network in sorted(networks):
        first = int(network.network_address)
        last = int(network.broadcast_address)
        if spans and first <= spans[-1][1] + 1:
            spans[-1] = (spans[-1][0], max(last, spans[-1][1]))
        else:
            spans.append((first, last))
    return spans


def build_ip_list(networks, categories):
    missing = categories - networks.keys()
    if missing:
        raise ManagerError(f"No IPv4 entries for: {', '.join(sorted(missing))}")
    counts = {name: len(networks[name]) for name in sorted(categories)}
    selected = [network for name in counts for network in networks[name]]
    collapsed = list(collapse_addresses(selected))
    spans = address_spans(selected)
    if not spans or spans != address_spans(collapsed):
        raise ManagerError("Could not verify the address coverage of the proposed list")

    return {
        "kind": IP_LIST_KIND,
        "address_list": LIST_NAME,
        "categories": counts,
        "input_entries": len(selected),
        "output_entries": len(collapsed),
        "covered_ipv4_addresses": sum(last - first + 1 for first, last in spans),
        "cidrs": [str(network) for network in collapsed],
    }


def read_config(path):
    if path is None:
        return {}
    with path.open("rb") as file:
        config = tomllib.load(file)
    for section in ("iplist", "routeros"):
        if section in config and not isinstance(config[section], dict):
            raise ManagerError(f"[{section}] must be a TOML table")
    return config


def https_url(value, label):
    error = f"{label} must be an HTTPS URL without credentials, a query, or a fragment"
    if not isinstance(value, str) or any(char.isspace() for char in value):
        raise ManagerError(error)
    try:
        url = urlsplit(value)
        valid_port = url.port != 0
    except ValueError as exc:
        raise ManagerError(error) from exc
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or "?" in value
        or "#" in value
        or not valid_port
    ):
        raise ManagerError(error)
    return url


def https_get(url, target, service, *, timeout, headers=None, context=None, connection=None):
    return https_request(
        url, target, service, timeout=timeout, headers=headers, context=context,
        connection=connection,
    )


def https_request(url, target, service, *, timeout, headers=None, context=None,
                  method="GET", data=None, connection=None):
    owns_connection = connection is None
    if owns_connection:
        connection = http.client.HTTPSConnection(
            url.hostname, url.port, timeout=timeout, context=context
        )
    try:
        if data is None:
            connection.request(method, target, headers=headers or {})
        else:
            connection.request(
                method,
                target,
                body=json.dumps(data).encode("utf-8"),
                headers={**(headers or {}), "Content-Type": "application/json"},
            )
        response = connection.getresponse()
        expected = {"GET": (200,), "PUT": (200, 201), "DELETE": (200, 204)}
        if response.status not in expected[method]:
            hint = ""
            if service == "RouterOS" and response.status in (401, 403):
                hint = " (check the credentials, REST access, and account permissions)"
            operation = f" {method}" if method != "GET" else ""
            raise ManagerError(f"{service}{operation} returned HTTP {response.status}{hint}")
        body = response.read(MAX_RESPONSE_BYTES + 1)
    except (OSError, http.client.HTTPException) as error:
        raise ManagerError(f"{service} request failed: {error}") from error
    finally:
        if owns_connection:
            connection.close()
    if len(body) > MAX_RESPONSE_BYTES:
        raise ManagerError(f"{service} response is too large")
    return body.decode("utf-8-sig")


def fetch_iplist(settings, options):
    url = https_url(settings.get("url", IPLIST_URL), "iplist.url")
    target = f"{url.path or '/'}?{urlencode(options)}"
    return https_get(url, target, "IPList", timeout=30)


def router_connection(settings, config_path):
    url = https_url(settings.get("url"), "routeros.url")
    if url.path not in ("", "/"):
        raise ManagerError("routeros.url must contain only the scheme, host, and optional port")
    username = settings.get("username")
    if not isinstance(username, str) or not username.strip() or ":" in username:
        raise ManagerError("routeros.username must be set and must not contain a colon")
    password = settings.get("password")
    if not isinstance(password, str) or not password:
        raise ManagerError("routeros.password must be a non-empty string in the TOML file")
    timeout = settings.get("timeout_seconds", 10)
    if type(timeout) is not int or timeout < 1:
        raise ManagerError("routeros.timeout_seconds must be a positive integer")
    ca_file = settings.get("ca_file")
    if ca_file is not None and (not isinstance(ca_file, str) or not ca_file.strip()):
        raise ManagerError("routeros.ca_file must be a non-empty path")
    if ca_file is None:
        context = ssl.create_default_context()
    else:
        ca_path = config_path.parent / Path(ca_file).expanduser()
        context = ssl.create_default_context(cafile=str(ca_path))

    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return url, {
        "timeout": timeout,
        "headers": {"Authorization": f"Basic {token}", "Accept": "application/json"},
        "context": context,
    }


def read_router_list(settings, config_path, *, properties="list,address"):
    url, options = router_connection(settings, config_path)
    return fetch_router_list(url, options, properties)


def fetch_router_list(url, options, properties):
    query = urlencode({"list": LIST_NAME, ".proplist": properties})
    response = https_get(url, f"{ROUTER_LIST_PATH}?{query}", "RouterOS", **options)
    try:
        rows = json.loads(response)
    except json.JSONDecodeError as error:
        raise ManagerError("RouterOS returned an invalid JSON address list") from error
    if not isinstance(rows, list) or any(
        not isinstance(row, dict)
        or row.get("list") != LIST_NAME
        or not isinstance(row.get("address"), str)
        or not row["address"]
        for row in rows
    ):
        raise ManagerError("RouterOS returned an unexpected address list")
    return rows


def check_router(settings, config_path):
    return len(read_router_list(settings, config_path))


def is_managed(row):
    return row.get("comment") == MANAGED_COMMENT and row.get("dynamic") not in ("true", True)


def compare_router_list(cidrs, rows):
    desired = {IPv4Network(cidr) for cidr in cidrs}
    kept_networks = set()
    keep, remove, unmanaged = [], [], []
    ids = set()
    for row in rows:
        row_id = row.get(".id")
        if not isinstance(row_id, str) or not re.fullmatch(r"\*[0-9A-Fa-f]+", row_id) or row_id in ids:
            raise ManagerError("RouterOS returned an invalid or duplicate address-list ID")
        ids.add(row_id)

    for row in sorted(rows, key=lambda entry: entry[".id"]):
        if not is_managed(row):
            unmanaged.append(row)
            continue

        try:
            network = IPv4Network(row["address"])
        except ValueError as error:
            raise ManagerError("RouterOS returned an invalid IPv4 address in a managed entry") from error

        if (
            row.get("disabled") in ("true", True)
            or network not in desired
            or network in kept_networks
        ):
            remove.append(row)
        else:
            keep.append(row)
            kept_networks.add(network)

    return {
        "add": [str(network) for network in sorted(desired - kept_networks)],
        "remove": remove,
        "keep": keep,
        "unmanaged": unmanaged,
    }


def row_state(row):
    return str(IPv4Network(row["address"])), row.get("disabled") in ("true", True)


def add_router_entry(url, options, cidr, *, disabled=False):
    https_request(
        url, ROUTER_LIST_PATH, "RouterOS", **options, method="PUT",
        data={"list": LIST_NAME, "address": cidr, "comment": MANAGED_COMMENT,
              "disabled": "true" if disabled else "false"},
    )


def remove_router_entry(url, options, row):
    https_request(url, f"{ROUTER_LIST_PATH}/{row['.id']}", "RouterOS", **options, method="DELETE")


def read_document(path, *, kind, next_step):
    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8-sig")
    except FileNotFoundError as error:
        raise ManagerError(f"File not found: {path}. {next_step}") from error
    except (OSError, UnicodeError) as error:
        raise ManagerError(f"Could not read {path}: {error}. {next_step}") from error

    try:
        report = json.loads(text)
    except json.JSONDecodeError as error:
        raise ManagerError(
            f"Invalid JSON in {path} at line {error.lineno}, column {error.colno}: "
            f"{error.msg}. {next_step}"
        ) from error
    if not isinstance(report, dict) or report.get("kind") != kind:
        raise ManagerError(f"{path} is not a valid {kind} file. {next_step}")
    if report.get("address_list") != LIST_NAME:
        raise ManagerError(f"{path} must target {LIST_NAME}. {next_step}")
    cidrs = report.get("cidrs")
    if not isinstance(cidrs, list) or not cidrs or any(not isinstance(cidr, str) for cidr in cidrs):
        raise ManagerError(f"{path} must contain at least one IPv4 CIDR. {next_step}")
    try:
        canonical = [str(cidr) for cidr in collapse_addresses(IPv4Network(cidr) for cidr in cidrs)]
    except ValueError as error:
        raise ManagerError(f"{path} contains an invalid IPv4 CIDR. {next_step}") from error
    if cidrs != canonical:
        raise ManagerError(f"{path} must contain sorted, aggregated IPv4 CIDRs. {next_step}")
    return report, sha256(raw).hexdigest()


def restore_managed_list(url, options, before, attempted_adds):
    current = fetch_router_list(url, options, ROUTER_LIST_FIELDS)
    compare_router_list([], current)  # Validate IDs and managed addresses before recovery.
    prior_ids = {row[".id"] for row in before}
    wanted = Counter(row_state(row) for row in before if is_managed(row))
    actual = Counter(row_state(row) for row in current if is_managed(row))
    for (cidr, disabled), count in (wanted - actual).items():
        for _ in range(count):
            add_router_entry(url, options, cidr, disabled=disabled)
    extras = actual - wanted
    for row in current:
        if is_managed(row) and row[".id"] not in prior_ids:
            state = row_state(row)
            if extras[state] and state[0] in attempted_adds:
                remove_router_entry(url, options, row)
                extras[state] -= 1
    restored = fetch_router_list(url, options, ROUTER_LIST_FIELDS)
    compare_router_list([], restored)
    if Counter(row_state(row) for row in restored if is_managed(row)) != wanted:
        raise ManagerError("The restored managed list does not match the snapshot")


@contextmanager
def router_write_lock():
    APPLY_LOG_DIR.mkdir(parents=True, exist_ok=True)
    with (APPLY_LOG_DIR / "apply.lock").open("a", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ManagerError("Another apply or remove is running in this directory") from error
        yield


def update_router_list(url, options, before, *, add, remove, operation, run=None):
    run = run or RunLog()
    run.stage("Saving snapshot")
    target = url.geturl().rstrip("/")
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=APPLY_LOG_DIR, prefix=f"{operation}-snapshot-",
        suffix=".json", delete=False,
    ) as file:
        snapshot = file.name
        json.dump({"router_url": target, "address_list": LIST_NAME, "entries": before}, file, indent=2)
        file.write("\n")
    run.note(f"Snapshot: {snapshot}")
    attempted_adds = set()
    request = None
    try:
        with closing(http.client.HTTPSConnection(
            url.hostname, url.port, timeout=options["timeout"], context=options["context"]
        )) as connection:
            request_options = {**options, "connection": connection}
            if add:
                run.stage("Adding entries", total=len(add))
                for index, cidr in enumerate(add, 1):
                    request = f"PUT {cidr}"
                    attempted_adds.add(cidr)
                    add_router_entry(url, request_options, cidr)
                    run.progress(index)
            request = None
            if remove:
                run.stage("Checking rows to remove")
                current = fetch_router_list(url, request_options, ROUTER_LIST_FIELDS)
                by_id = {row[".id"]: row for row in current if ".id" in row}
                if any(by_id.get(row[".id"]) != row for row in remove):
                    raise ManagerError("A planned removal changed before deletion")
                run.stage("Removing entries", total=len(remove))
                for index, row in enumerate(remove, 1):
                    request = f"DELETE {row['.id']} ({row['address']})"
                    remove_router_entry(url, request_options, row)
                    run.progress(index)
            request = None
            run.stage("Verifying address list")
            after = fetch_router_list(url, request_options, ROUTER_LIST_FIELDS)
            compare_router_list([], after)
            removed_ids = {row[".id"] for row in remove}
            expected = Counter(
                row_state(row) for row in before if is_managed(row) and row[".id"] not in removed_ids
            )
            expected.update((cidr, False) for cidr in add)
            if Counter(row_state(row) for row in after if is_managed(row)) != expected:
                raise ManagerError("RouterOS verification did not match the requested changes")
    except (ManagerError, OSError, UnicodeError, KeyboardInterrupt) as error:
        reason = str(error) or "Interrupted"
        run.finish_phase(failed=True)
        if request is not None:
            run.note(f"{request} failed: {reason}", level="ERROR")
        run.stage("Restoring managed entries")
        try:
            restore_managed_list(url, options, before, attempted_adds)
        except (ManagerError, OSError, UnicodeError) as recovery_error:
            raise ManagerError(
                f"{operation.capitalize()} failed: {reason}. Rollback could not be verified: {recovery_error}. "
                f"Snapshot: {snapshot}"
            ) from error
        run.finish_phase()
        run.note("Rollback verified")
        raise ManagerError(f"{operation.capitalize()} failed: {reason}. Restored managed entries. Snapshot: {snapshot}") from error

    run.finish_phase()
    run.note(f"Verified changes: added={len(add)} removed={len(remove)} total={len(after)}")
    return snapshot, len(after)


def apply_report(settings, config_path, report_path, *, run=None):
    run = run or RunLog()
    run.stage("Reading deployment plan")
    run.note(f"Deployment plan: {report_path}")
    report, _ = read_document(report_path, kind=DEPLOY_PLAN_KIND, next_step=SELECT_PLAN)
    source = report.get("source")
    if (
        not isinstance(report.get("router_diff"), dict)
        or not isinstance(report.get("router_url"), str)
        or not isinstance(source, dict)
        or not isinstance(source.get("path"), str)
        or not Path(source["path"]).is_absolute()
        or not isinstance(source.get("sha256"), str)
        or not re.fullmatch(r"[a-f0-9]{64}", source["sha256"])
    ):
        raise ManagerError(f"Deployment plan {report_path} is incomplete. {CREATE_PLAN}")
    url, options = router_connection(settings, config_path)
    target = url.geturl().rstrip("/")
    run.note(f"RouterOS: {target}")
    if report["router_url"] != target:
        raise ManagerError(
            f"Report {report_path} targets a different router. "
            "Run check with the same configuration file you use for apply."
        )
    cidrs = report["cidrs"]
    with router_write_lock():
        source_path = Path(source["path"])
        run.note(f"Source IP list: {source_path}")
        ip_list, digest = read_document(source_path, kind=IP_LIST_KIND, next_step=CREATE_PLAN)
        if digest != source["sha256"] or ip_list["cidrs"] != cidrs:
            raise ManagerError(f"Input list {source_path} changed since check. {CREATE_PLAN}")
        run.stage("Reading MikroTik address list")
        before = fetch_router_list(url, options, ROUTER_LIST_FIELDS)
        diff = compare_router_list(cidrs, before)
        if not (diff["add"] or diff["remove"]):
            run.note(f"No changes. total={len(before)} managed={len(cidrs)}")
            print(
                f"{LIST_NAME} is up to date. No changes. "
                f"Total: {len(before):,} entries ({len(cidrs):,} managed)."
            )
            return
        if any(diff[key] != report["router_diff"].get(key) for key in ("add", "remove", "keep")):
            raise ManagerError("RouterOS entries changed since check. Run check again.")
        snapshot, total = update_router_list(
            url, options, before, add=diff["add"], remove=diff["remove"], operation="apply", run=run
        )

        print(
            f"Applied {LIST_NAME}: {len(diff['add']):,} added, {len(diff['remove']):,} removed. "
            f"Total: {total:,} entries ({len(cidrs):,} managed)."
        )
        print(f"Snapshot: {snapshot}")


def remove_entries(settings, config_path, addresses, *, remove_all, dry_run, run=None):
    run = run or RunLog()
    try:
        requested = {IPv4Network(address) for address in addresses}
    except ValueError as error:
        raise ManagerError(f"Specify a valid IPv4 address or exact CIDR: {error}") from error

    url, options = router_connection(settings, config_path)
    run.note(f"RouterOS: {url.geturl().rstrip('/')}")
    run.note(f"Remove selection: {'all managed entries' if remove_all else len(requested)}; dry_run={dry_run}")
    with nullcontext() if dry_run else router_write_lock():
        run.stage("Reading MikroTik address list")
        before = fetch_router_list(url, options, ROUTER_LIST_FIELDS)
        managed = compare_router_list([], before)["remove"]
        selected = [
            row for row in managed
            if remove_all or IPv4Network(row["address"]) in requested
        ]
        missing = requested - {IPv4Network(row["address"]) for row in selected}
        if missing:
            message = "No exact managed entry for: " + ", ".join(map(str, sorted(missing)))
            run.note(message)
            print(message)
        if dry_run:
            message = f"Dry run: {len(selected):,} managed entries would be removed from {LIST_NAME}."
            run.note(message)
            print(message)
        elif selected:
            snapshot, _ = update_router_list(
                url, options, before, add=[], remove=selected, operation="remove", run=run
            )
            print(f"Removed {len(selected):,} managed entries from {LIST_NAME}.")
            print(f"Snapshot: {snapshot}")
        else:
            message = f"No matching managed entries in {LIST_NAME}. No changes."
            run.note(message)
            print(message)


def save_report(report, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    file = NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    )
    temporary_path = Path(file.name)
    try:
        with file:
            json.dump(report, file, indent=2)
            file.write("\n")
        temporary_path.replace(path)
    finally:
        temporary_path.unlink(missing_ok=True)


def print_ip_list_summary(plan):
    print(f"Address list: {plan['address_list']}")
    categories = ", ".join(plan["categories"])
    print(f"Categories ({len(plan['categories'])}): {categories}")
    print(f"CIDR entries: {plan['input_entries']:,} input, {plan['output_entries']:,} proposed")
    print(f"IPv4 address coverage: {plan['covered_ipv4_addresses']:,}")
    print(f"IP list: {IP_LIST_PATH}")


def check_report(settings, config_path, input_path, *, run=None):
    run = run or RunLog()
    run.stage("Reading IP list")
    run.note(f"Input file: {input_path}")
    plan, digest = read_document(input_path, kind=IP_LIST_KIND, next_step=CREATE_IP_LIST)
    input_path = input_path.absolute()
    run.stage("Reading MikroTik address list")
    router_url = https_url(settings.get("url"), "routeros.url").geturl().rstrip("/")
    run.note(f"RouterOS: {router_url}")
    rows = read_router_list(settings, config_path, properties=ROUTER_LIST_FIELDS)
    run.stage("Comparing address lists")
    plan["kind"] = DEPLOY_PLAN_KIND
    plan["source"] = {"path": str(input_path), "sha256": digest}
    plan["router_url"] = router_url
    diff = compare_router_list(plan["cidrs"], rows)
    plan["router_diff"] = diff
    run.stage("Saving deployment plan")
    save_report(plan, DEPLOY_PLAN_PATH)
    message = (
        f"RouterOS plan: {len(diff['add']):,} to add, {len(diff['remove']):,} to remove, "
        f"{len(diff['keep']):,} to keep, {len(diff['unmanaged']):,} unmanaged"
    )
    run.note(message)
    run.note(f"Deployment plan: {DEPLOY_PLAN_PATH}")
    print(f"Address list: {LIST_NAME}")
    print(f"RouterOS: {plan['router_url']}")
    print(message)
    print(f"Deployment plan: {DEPLOY_PLAN_PATH}")


def main(argv=None):
    program = "./iplist_manager.py"
    parser = argparse.ArgumentParser(
        prog=program,
        usage="%(prog)s [--config FILE] COMMAND [OPTIONS]",
        add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Build an IPv4 destination list from IPList categories.\n\n"
            "Commands:\n"
            "  sets           List available IPList resource sets.\n"
            f"  get            Build {IP_LIST_PATH} from an IPList export.\n"
            f"  check          Compare the IP list with {LIST_NAME} and save {DEPLOY_PLAN_PATH}.\n"
            f"  apply          Apply the deployment plan to {LIST_NAME}.\n"
            f"  remove         Delete selected managed entries from {LIST_NAME}.\n"
            "  test-conn      Test RouterOS connectivity and read access."
        ),
        epilog=(
            "Examples:\n"
            f"  {program} sets\n"
            f"  {program} get ai youtube\n"
            f"  {program} get --all\n"
            f"  {program} --config config.toml check\n"
            f"  {program} --config config.toml apply\n"
            f"  {program} --config config.toml remove --all --dry-run\n"
            f"  {program} --config config.toml test-conn\n\n"
            "Offline input from a saved IPList export in MikroTik format:\n"
            f"  {program} get --input ip-list-compress.txt\n\n"
            f"Run {program} COMMAND --help for command-specific options."
        ),
    )
    global_options = parser.add_argument_group("Global options")
    global_options.add_argument("-h", "--help", action="help", help="Show this help and exit.")
    global_options.add_argument(
        "--config",
        type=Path,
        metavar="FILE",
        help="Read TOML settings. Required for commands that contact MikroTik.",
    )
    commands = parser.add_subparsers(
        dest="command", required=True, prog=program, help=argparse.SUPPRESS
    )
    sets_parser = commands.add_parser(
        "sets",
        description="List IPList resource sets with IPv4 entries from IPList or a saved MikroTik export.",
    )
    sets_parser.add_argument(
        "--file", type=Path, metavar="FILE", help="List resource sets in a saved MikroTik export."
    )
    get_parser = commands.add_parser(
        "get",
        description=(
            f"Build {IP_LIST_PATH} from IPList or a saved MikroTik export. "
            "Specify categories to download, or use --all for the full IPv4 export. "
            "With --input and no category arguments, all categories in the file are included."
        ),
    )
    get_parser.add_argument(
        "--input", type=Path, metavar="FILE",
        help="Read a saved IPList export in MikroTik format without using the network.",
    )
    get_parser.add_argument(
        "--all", action="store_true",
        help="Download all IPv4 categories from IPList in one request.",
    )
    get_parser.add_argument(
        "--json", action="store_true",
        help=f"Print JSON to stdout instead of writing {IP_LIST_PATH}.",
    )
    get_parser.add_argument(
        "categories", nargs="*", metavar="CATEGORY", help="IPv4 category names to include."
    )
    commands.add_parser(
        "test-conn",
        usage=f"{program} --config FILE test-conn [--help]",
        description=(
            f"Read {LIST_NAME} over HTTPS and report its entry count. "
            "Use --config FILE before test-conn to specify the RouterOS settings."
        ),
    )
    check_parser = commands.add_parser(
        "check", description=f"Compare the IP list with MikroTik and save {DEPLOY_PLAN_PATH}."
    )
    check_parser.add_argument(
        "--input", type=Path, metavar="FILE", default=IP_LIST_PATH,
        help=f"Path to the IP list (default: {IP_LIST_PATH}).",
    )
    apply_parser = commands.add_parser(
        "apply",
        usage=f"{program} --config FILE apply [--input FILE]",
        description="Apply a deployment plan from check and verify RouterOS.",
    )
    apply_parser.add_argument(
        "--input", type=Path, metavar="FILE", default=DEPLOY_PLAN_PATH,
        help=f"Path to the deployment plan (default: {DEPLOY_PLAN_PATH}).",
    )
    remove_parser = commands.add_parser(
        "remove",
        usage=f"{program} --config FILE remove (--all | IP/CIDR ...) [--dry-run]",
        description=(
            f"Remove managed static entries from {LIST_NAME}. "
            "An IP matches only its exact /32 entry. Use --dry-run to see the count before deleting."
        ),
    )
    remove_parser.add_argument("--all", action="store_true", help="Select every managed entry.")
    remove_parser.add_argument("--dry-run", action="store_true", help="Show what would be removed.")
    remove_parser.add_argument("addresses", metavar="IP/CIDR", nargs="*", help="Exact IPv4 entries to remove.")
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        parser.print_help()
        return 0
    args = parser.parse_args(argv)
    if args.command == "remove":
        if args.all and args.addresses:
            remove_parser.error("Choose --all or specific IP/CIDR entries.")
        if not (args.all or args.addresses):
            remove_parser.print_help()
            return 0

    with RunLog(args.command, RUN_LOG_DIR) as run:
        return run_command(args, program, run)


def run_command(args, program, run):
    try:
        if args.command in ("check", "apply", "remove", "test-conn") and args.config is None:
            raise ManagerError(
                f"Use --config FILE before {args.command} to specify RouterOS. "
                f"Example: {program} --config config.toml {args.command}. "
                "Use config.example.toml as the template for config.toml."
            )
        if args.config is not None:
            run.stage("Reading configuration")
            run.note(f"Configuration file: {args.config}")
        config = read_config(args.config)
        router_settings = config.get("routeros", {})
        password = router_settings.get("password")
        if isinstance(password, str):
            run.password = password
        if args.command == "check":
            check_report(router_settings, args.config, args.input, run=run)
            return 0
        if args.command == "apply":
            apply_report(router_settings, args.config, args.input, run=run)
            return 0
        if args.command == "remove":
            remove_entries(
                router_settings, args.config, args.addresses,
                remove_all=args.all, dry_run=args.dry_run, run=run,
            )
            return 0
        if args.command == "test-conn":
            run.stage("Testing RouterOS connection")
            router_url = https_url(router_settings.get("url"), "routeros.url")
            run.note(f"RouterOS: {router_url.hostname}:{router_url.port or 443}")
            count = check_router(router_settings, args.config)
            message = f"RouterOS REST read succeeded. {LIST_NAME}: {count} entries."
            run.note(message)
            print(message)
            return 0

        iplist = config.get("iplist", {})
        if args.command == "sets":
            if args.file is not None:
                run.stage("Reading saved MikroTik export")
                run.note(f"Input file: {args.file}")
                names = sorted(parse_export(args.file.read_text(encoding="utf-8-sig")))
            else:
                options = [("format", "custom"), ("data", "cidr4"), ("template", "{group}")]
                run.stage("Fetching IPList catalog")
                names = parse_catalog(fetch_iplist(iplist, options))
            run.note(f"Resource sets: {len(names)}")
            print("\n".join(names))
            return 0

        categories = set(args.categories)
        if args.all and (categories or args.input is not None):
            raise ManagerError("Use --all on its own or with --json. To read a full local export, use --input FILE.")
        if any(not CATEGORY.fullmatch(name) for name in categories):
            raise ManagerError("Category names may contain letters, digits, hyphens, and underscores")
        if args.input is not None:
            run.stage("Reading saved MikroTik export")
            run.note(f"Input file: {args.input}")
            try:
                networks = parse_export(args.input.read_text(encoding="utf-8-sig"))
            except (ManagerError, OSError, UnicodeError) as error:
                raise ManagerError(f"Could not use {args.input} as a MikroTik export: {error}") from error
            categories = categories or set(networks)
        else:
            if not categories and not args.all:
                raise ManagerError(
                    "Specify at least one category to download, use --all for every category, "
                    "or use --input FILE for a saved MikroTik export"
                )
            options = [("format", "mikrotik"), ("data", "cidr4")]
            options.extend(("group", name) for name in sorted(categories))
            run.stage("Downloading IPv4 export from IPList")
            run.note("Selected resource sets: " + ("all" if args.all else ", ".join(sorted(categories))))
            networks = parse_export(fetch_iplist(iplist, options))
            if args.all:
                categories = set(networks)
            elif networks.keys() - categories:
                raise ManagerError("IPList returned categories outside the requested set")
        run.stage("Aggregating and verifying IPv4 coverage")
        plan = build_ip_list(networks, categories)
        run.note(
            f"Resource sets={len(categories)}, input CIDRs={plan['input_entries']}, "
            f"output CIDRs={plan['output_entries']}, IPv4 addresses={plan['covered_ipv4_addresses']}"
        )
        if args.json:
            run.note("Output: JSON on stdout")
            print(json.dumps(plan, indent=2))
        else:
            run.stage("Saving IP list")
            save_report(plan, IP_LIST_PATH)
            run.note(f"IP list: {IP_LIST_PATH}")
            print_ip_list_summary(plan)
        return 0
    except (ManagerError, OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        detail = "Invalid TOML configuration" if isinstance(error, tomllib.TOMLDecodeError) else str(error)
        run.fail(detail)
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        run.fail("Interrupted", status=130)
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
