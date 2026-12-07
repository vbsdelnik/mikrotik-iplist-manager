#!/usr/bin/env python3

"""Preview IPv4 destination lists and check read access to RouterOS."""

import argparse
import base64
import getpass
import http.client
from ipaddress import IPv4Network, collapse_addresses
import json
import os
from pathlib import Path
import re
import shlex
import ssl
import sys
import tomllib
from urllib.parse import urlencode, urlsplit

IPLIST_URL = "https://iplist.opencck.org/"
LIST_NAME = "iplist-vpn"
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


def preview(networks, categories):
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


def https_get(url, target, service, *, timeout, headers=None, context=None):
    connection = http.client.HTTPSConnection(
        url.hostname, url.port, timeout=timeout, context=context
    )
    try:
        connection.request("GET", target, headers=headers or {})
        response = connection.getresponse()
        if response.status != 200:
            hint = ""
            if service == "RouterOS" and response.status in (401, 403):
                hint = " (check the credentials, REST access, and account permissions)"
            raise ManagerError(f"{service} returned HTTP {response.status}{hint}")
        body = response.read(MAX_RESPONSE_BYTES + 1)
    except (OSError, http.client.HTTPException) as error:
        raise ManagerError(f"{service} request failed: {error}") from error
    finally:
        connection.close()
    if len(body) > MAX_RESPONSE_BYTES:
        raise ManagerError(f"{service} response is too large")
    return body.decode("utf-8-sig")


def fetch_iplist(settings, options):
    url = https_url(settings.get("url", IPLIST_URL), "iplist.url")
    target = f"{url.path or '/'}?{urlencode(options)}"
    return https_get(url, target, "IPList", timeout=30)


def check_router(settings, config_path):
    url = https_url(settings.get("url"), "routeros.url")
    if url.path not in ("", "/"):
        raise ManagerError("routeros.url must contain only the scheme, host, and optional port")
    username = settings.get("username")
    if not isinstance(username, str) or not username.strip() or ":" in username:
        raise ManagerError("routeros.username must be set and must not contain a colon")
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

    password = os.environ.get("MIKROTIK_PASSWORD")
    if password is None and sys.stdin.isatty():
        password = getpass.getpass("RouterOS password: ")
    if not password:
        raise ManagerError("Enter a RouterOS password at a terminal or set MIKROTIK_PASSWORD")

    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    query = urlencode({"list": LIST_NAME, ".proplist": "list,address"})
    response = https_get(
        url,
        f"/rest/ip/firewall/address-list?{query}",
        "RouterOS",
        timeout=timeout,
        headers={"Authorization": f"Basic {token}", "Accept": "application/json"},
        context=context,
    )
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
    return len(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="path to a TOML configuration file")
    commands = parser.add_subparsers(dest="command", required=True)
    categories_parser = commands.add_parser("categories", help="list IPv4 categories")
    preview_parser = commands.add_parser("preview", help="print the proposed list as JSON")
    for command in (categories_parser, preview_parser):
        command.add_argument("--file", type=Path, help="read a saved IPList MikroTik export")
    preview_parser.add_argument("categories", nargs="*", help="categories to include")
    commands.add_parser("check-router", help="read the current iplist-vpn list over HTTPS")
    args = parser.parse_args(argv)

    try:
        config = read_config(args.config)
        if args.command == "check-router":
            count = check_router(config.get("routeros", {}), args.config)
            print(f"RouterOS REST read succeeded. {LIST_NAME}: {count} entries.")
            return 0

        iplist = config.get("iplist", {})
        if args.command == "categories":
            if args.file is not None:
                names = sorted(parse_export(args.file.read_text(encoding="utf-8-sig")))
            else:
                options = [("format", "custom"), ("data", "cidr4"), ("template", "{group}")]
                names = parse_catalog(fetch_iplist(iplist, options))
            print("\n".join(names))
            return 0

        categories = set(args.categories)
        if any(not CATEGORY.fullmatch(name) for name in categories):
            raise ManagerError("Category names may contain letters, digits, hyphens, and underscores")
        if args.file is not None:
            networks = parse_export(args.file.read_text(encoding="utf-8-sig"))
            categories = categories or set(networks)
        else:
            if not categories:
                raise ManagerError("Specify at least one category or a local export with --file")
            options = [("format", "mikrotik"), ("data", "cidr4")]
            options.extend(("group", name) for name in sorted(categories))
            networks = parse_export(fetch_iplist(iplist, options))
            if networks.keys() - categories:
                raise ManagerError("IPList returned categories outside the requested set")
        print(json.dumps(preview(networks, categories), indent=2))
        return 0
    except (ManagerError, OSError, UnicodeError, tomllib.TOMLDecodeError, EOFError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
