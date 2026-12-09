# mikrotik-iplist-manager

A command-line tool for Linux that builds an IPv4 destination address list from selected IPList categories. The target MikroTik address list is `iplist-vpn`. RouterOS can use this list as a destination match in separately configured policy-based routing (PBR) rules.

## Workflow

The tool runs on demand with Python 3.11 or later and uses the standard library.

```sh
./iplist_manager.py sets
./iplist_manager.py get ai youtube
./iplist_manager.py --config config.toml check
./iplist_manager.py --config config.toml apply
```

| Command | Description |
| --- | --- |
| `sets [--file FILE]` | List IPList resource sets from IPList or a saved MikroTik export. |
| `get [--all \| --input FILE] [--json] [CATEGORY ...]` | Build `json/ip-list.json` from IPList or a saved MikroTik export. |
| `--config FILE check [--input FILE]` | Read `json/ip-list.json`, compare it with MikroTik, and write `json/deploy.json`. |
| `--config FILE apply [--input FILE]` | Read `json/deploy.json`, apply the checked changes, and verify the resulting list. |
| `--config FILE remove (--all or IP/CIDR ...) [--dry-run]` | Remove selected managed entries from MikroTik. |
| `--config FILE test-conn` | Test RouterOS read access and show the address-list entry count. |

Run `./iplist_manager.py` for examples or `./iplist_manager.py COMMAND --help` for command options. Put `--config FILE` before the command.

### Get an IP list

For a download, name the categories to include or use `--all` to fetch the full IPv4 export in one request.

```sh
./iplist_manager.py get ai youtube
./iplist_manager.py get --all
```

`--all` can be used with `--json`. Use `--input` for a saved export in MikroTik format:

```sh
./iplist_manager.py get --input ip-list-compress.txt
./iplist_manager.py get --input ip-list-compress.txt ai youtube
```

The first command includes all categories in the file. The second includes only `ai` and `youtube`. Both modes aggregate overlapping and adjacent CIDRs and verify that the exact IPv4 coverage is preserved. [IPList](https://github.com/rekryt/iplist)

By default, `get` prints a summary and writes `json/ip-list.json` under the current directory. With `--json`, it prints the full list and metadata to standard output. Redirect that output to a file if you want to pass it to `check`.

### Check and apply

If a default file is missing, run the preceding command to create it or pass an existing file with `--input`.

```sh
./iplist_manager.py --config config.toml check --input another-ip-list.json
./iplist_manager.py --config config.toml apply --input another-deploy.json
```

`check` only reads RouterOS and always writes its plan to `json/deploy.json` under the current directory. The plan includes the RouterOS URL, the source file path and checksum, and the proposed changes. Only static entries with the exact comment `iplist-manager` are managed.

`apply` requires the RouterOS `write` policy. It checks the source file and the router before making changes. Run `check` again if the source file moved or its content changed, or if the managed entries no longer match the plan. A repeated apply with the same plan produces no changes once the router matches it.

Before modifying the router, `apply` saves a snapshot under `logs/apply-snapshot-*.json`. It adds new CIDRs before removing obsolete managed entries, reads back the result, and prints the total and managed entry counts. If an update fails, it attempts to restore the previous managed entries and reports whether recovery could be verified.

The tool creates `json/` as needed. Git ignores `json/` and `logs/`.

`apply` and `remove` send their REST requests in order over a shared HTTPS connection. RouterOS still processes each change individually, and the tool verifies the final list after the series finishes.

### Remove managed entries

Use `remove` to delete entries currently on MikroTik. Pass one or more exact IPv4 addresses or CIDRs, or use `--all` to select every managed entry. A bare IPv4 address matches its `/32` entry. A broader network containing the address remains in place.

```sh
./iplist_manager.py --config config.toml remove 192.0.2.1 --dry-run
./iplist_manager.py --config config.toml remove 192.0.2.1
./iplist_manager.py --config config.toml remove --all --dry-run
./iplist_manager.py --config config.toml remove --all
```

A dry run reads the live list and prints the count. Deletion requires the RouterOS `write` policy and affects only static entries with the exact comment `iplist-manager`. The tool saves a snapshot under `logs/remove-snapshot-*.json`, verifies the remaining managed entries, and attempts recovery after a partial failure.

## RouterOS connection

Use HTTPS via `www-ssl` on RouterOS 7 and a dedicated account with `read,api,rest-api` policies for the prototype. RouterOS REST uses HTTP Basic authentication. [RouterOS REST API](https://manual.mikrotik.com/docs/developer-guides/rest-api/)

For a new local configuration, copy the template with owner-only permissions. Git ignores `config.toml`.

```sh
install -m 600 config.example.toml config.toml
```

If the router uses a private CA, save its public PEM-encoded CA certificate as `certs/router-ca.crt` and uncomment `ca_file` in `config.toml`. Git ignores the local certificate files.

Set the connection values in `config.toml`, then run the check.

```sh
./iplist_manager.py --config config.toml test-conn
```

| Setting | Value |
| --- | --- |
| `routeros.url` | HTTPS URL with the router's DNS name or IP and optional port, such as `https://router.example.net:8443`. Use a name or IP listed in the certificate. |
| `routeros.username` | Dedicated RouterOS account. |
| `routeros.password` | Password for the RouterOS account. Required for commands that connect to MikroTik. |
| `routeros.ca_file` | Optional PEM-encoded CA certificate, such as `certs/router-ca.crt`. Relative paths are resolved from the directory containing the TOML file. The system trust store is used when this is omitted. |
| `routeros.timeout_seconds` | Network timeout in seconds. Defaults to 10. |
| `iplist.url` | Optional alternate HTTPS IPList endpoint. Defaults to the public IPList service. |

## Progress and logs

In an interactive terminal, the tool shows the current phase on stderr. During `apply` and `remove`, the progress bar shows completed entries, the total, and elapsed time. Standard output retains summaries and JSON output from `get --json`.

Each command run creates its own log under `logs/runs/`. It records the input path, RouterOS target when applicable, stage timings, write checkpoints, counts, snapshot path, and the final exit code. On a write error, the log includes the affected CIDR or entry ID and the rollback result. It omits passwords, authentication headers, and configuration contents. The log path is printed on stderr in interactive sessions and on errors.

## Tests

```sh
./test_iplist_manager.py -v
```

The unit tests use sample exports and mock HTTP responses, so they can run offline.

## Planned commands

| Command | Description |
| --- | --- |
| `status` | Show enabled categories and verify the address list on MikroTik. |
| `enable CATEGORY [CATEGORY ...]` | Fetch newly enabled categories and apply the combined list. |
| `disable CATEGORY [CATEGORY ...]` | Rebuild and apply the list from cached data for the remaining categories. |
| `sync` | Fetch fresh data for all enabled categories and update the list. |
