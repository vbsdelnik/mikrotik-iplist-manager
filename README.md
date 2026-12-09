# mikrotik-iplist-manager

A command-line tool for Linux that builds an IPv4 destination address list from selected IPList categories. The target MikroTik address list is `iplist-vpn`. RouterOS can use this list as a destination match in separately configured policy-based routing (PBR) rules.

## Prototype

The prototype runs on demand with Python 3.11 or later and uses the standard library. It can list categories, build and verify a proposed address list, and check read access to RouterOS.

| Command | Description |
| --- | --- |
| `categories [--file FILE]` | List categories with IPv4 entries from IPList or a saved MikroTik export. |
| `preview [--file FILE] [--json] [CATEGORY ...]` | Show a summary and save the full JSON report. When downloading from IPList, specify at least one category. With `--file`, specify the categories to include or leave them out to use every category in the file. |
| `--config FILE check [--report FILE]` | Compare the preview report with MikroTik and save the checked plan. |
| `--config FILE apply --report FILE` | Apply a checked plan and verify the resulting list. |
| `--config FILE check-router` | Read `iplist-vpn` over RouterOS REST and report the entry count. |

```sh
./iplist_manager.py categories
./iplist_manager.py preview ai youtube
```

Use `--file` with `categories` or `preview` to work offline or reproduce a result from a saved IPList export in MikroTik format. The option takes the input file path.

```sh
./iplist_manager.py preview --file ip-list-compress.txt
```

Run `./iplist_manager.py` or `./iplist_manager.py --help` to see the available commands and examples. Run `./iplist_manager.py COMMAND --help` for command-specific options. Put `--config FILE` before the command.

The preview combines duplicates, nested networks, and adjacent CIDRs where possible. It compares IPv4 address ranges before and after aggregation to verify that the exact set of covered addresses is preserved. The live preview uses IPList's MikroTik CIDRv4 export, including IPList's default substitutions. [IPList](https://github.com/rekryt/iplist)

By default, `preview` prints counts and saves the full report to `logs/preview.json` in the current directory. Each successful preview replaces the previous report. Git ignores `logs/` in this repository. Use `--json` to print the full report to standard output for scripts.

## Compare a preview with MikroTik

```sh
./iplist_manager.py preview ai youtube
./iplist_manager.py --config config.toml check
```

`check` reads `logs/preview.json` by default. To use a different preview report, pass `check --report FILE`. It reads `iplist-vpn` from MikroTik and shows counts for entries to add, remove, or keep, plus unmanaged entries. The full plan, including `router_diff`, goes to `logs/check.json`.

A static entry is managed when its comment is exactly `iplist-manager`. Manual and dynamic entries appear under `unmanaged`, and the plan accounts for desired CIDRs using managed entries.

## Apply a checked report

Review the output from `check`, then pass the path to its report explicitly. The default output from `check` is `logs/check.json`.

```sh
./iplist_manager.py --config config.toml apply --report logs/check.json
```

`apply` requires the RouterOS `write` policy in addition to the read policies. It checks the report's RouterOS URL and verifies the managed entries still match the plan. It saves the original list to `logs/apply-snapshot-*.json`, adds new CIDRs before removing obsolete managed entries, and reads back the result. If a change fails, it attempts to restore the prior managed entries and reports whether recovery could be verified.

Running the same report again after a successful apply produces no changes. Run `check` again if the managed entries have changed since that report. A lock serializes applies started from the same directory.

## RouterOS connection

Use HTTPS via `www-ssl` on RouterOS 7 and a dedicated account with `read,api,rest-api` policies for the prototype. RouterOS REST uses HTTP Basic authentication. [RouterOS REST API](https://manual.mikrotik.com/docs/developer-guides/rest-api/)

For a new local configuration, copy the template with owner-only permissions. Git ignores `config.toml`.

```sh
install -m 600 config.example.toml config.toml
```

If the router uses a private CA, save its public PEM-encoded CA certificate as `certs/router-ca.crt` and uncomment `ca_file` in `config.toml`. Git ignores the local certificate files.

Set the connection values in `config.toml`, then run the check.

```sh
./iplist_manager.py --config config.toml check-router
```

| Setting | Value |
| --- | --- |
| `routeros.url` | HTTPS URL with the router's DNS name or IP and optional port, such as `https://router.example.net:8443`. Use a name or IP listed in the certificate. |
| `routeros.username` | Dedicated RouterOS account. |
| `routeros.password` | Password for the RouterOS account. Required for `check-router`. |
| `routeros.ca_file` | Optional PEM-encoded CA certificate, such as `certs/router-ca.crt`. Relative paths are resolved from the directory containing the TOML file. The system trust store is used when this is omitted. |
| `routeros.timeout_seconds` | Network timeout in seconds. Defaults to 10. |
| `iplist.url` | Optional alternate HTTPS IPList endpoint. Defaults to the public IPList service. |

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
| `disable --all` | Remove all entries managed by the tool. |
| `sync` | Fetch fresh data for all enabled categories and update the list. |
