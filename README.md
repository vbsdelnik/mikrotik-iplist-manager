# Mikrotik IPlist Manager

Build and deploy IPv4 destination lists to MikroTik from [IPList](#data-source) resource sets. The tool manages entries in `iplist-vpn`, which RouterOS can use as a destination match in separately configured policy-based routing (PBR) rules.

[IPList](#data-source) is a service that publishes IP addresses and CIDR ranges for themed resource sets such as `ai` and `youtube`. The available sets come from its catalog.

## Quick start

### 1. Get the tool

Use Python 3.11 or later on Linux or macOS. The tool uses the Python standard library and runs directly from the repository.

```sh
git clone https://github.com/vbsdelnik/mikrotik-iplist-manager.git
```

```sh
cd mikrotik-iplist-manager
```

```sh
./iplist_manager.py --help
```

### 2. Configure RouterOS

Use a reachable MikroTik running RouterOS 7. Run the following RouterOS commands in **WinBox → New Terminal** or over SSH.

#### Create a dedicated REST account

Create a group for the full workflow.

```routeros
/user/group/add name=rest-read-write policy=read,write,api,rest-api
```

Create the user and replace `SET_A_PASSWORD` with your own password.

```routeros
/user/add name=iplist-admin group=rest-read-write password="SET_A_PASSWORD"
```

The `read`, `api`, and `rest-api` policies are enough for `test-conn`, `check`, and `remove --dry-run`. The `write` policy allows `apply` and `remove` to change the address list.

#### Enable HTTPS

If `www-ssl` already uses a working certificate, use the existing HTTPS endpoint and continue to step 3.

The commands below use `192.168.88.1` as an example. Replace it in both certificate fields with the actual IP address you use to reach the router. Use that same address in `config.toml`.

Create a local certificate authority (CA).

```routeros
/certificate/add name=iplist-ca common-name=iplist-ca key-usage=key-cert-sign,crl-sign days-valid=3650
```

Sign the CA and wait until the signed certificate is available.

```routeros
/certificate/sign iplist-ca
```

Create the router’s HTTPS certificate.

```routeros
/certificate/add name=iplist-https common-name=192.168.88.1 subject-alt-name=IP:192.168.88.1 key-usage=tls-server days-valid=365
```

Sign the HTTPS certificate and wait until it is available.

```routeros
/certificate/sign iplist-https ca=iplist-ca
```

Assign the certificate to `www-ssl` and enable the service.

```routeros
/ip/service/set www-ssl certificate=iplist-https disabled=no
```

Export the public CA certificate.

```routeros
/certificate/export-certificate iplist-ca file-name=iplist-ca
```

In **WinBox → Files**, download `iplist-ca.crt` and save it as `certs/iplist-ca.crt` in the repository. [RouterOS REST API documentation](https://manual.mikrotik.com/docs/developer-guides/rest-api/)

### 3. Create the local configuration

Copy the template with owner-only permissions.

```sh
install -m 600 config.example.toml config.toml
```

Edit the `[routeros]` section in `config.toml`.

```toml
[routeros]
url = "https://192.168.88.1"
username = "iplist-admin"
password = "SET_A_PASSWORD"
ca_file = "certs/iplist-ca.crt"
```

Set `ca_file` when the router’s certificate is signed by a private CA. If the system trust store already trusts the certificate, omit that field. Include the port in the URL if `www-ssl` uses a port other than `443`.

Test the connection.

```sh
./iplist_manager.py --config config.toml test-conn
```

A successful test can show `0 entries` when `iplist-vpn` is empty.

### 4. Build and review the list

Show the available IPList resource sets.

```sh
./iplist_manager.py sets
```

Build `json/ip-list.json` for the sets you want on the router.

```sh
./iplist_manager.py get ai youtube
```

Compare the generated list with MikroTik and save the proposed changes to `json/deploy.json`.

```sh
./iplist_manager.py --config config.toml check
```

### 5. Apply the plan

Review the counts for entries to add, remove, and keep. Then apply the plan.

```sh
./iplist_manager.py --config config.toml apply
```

`apply` makes the managed entries match the selected sets. Include every set you want to keep. For example, `get ai youtube` builds a list for both sets, while `get youtube` builds a list for YouTube alone. Manual entries stay in place.

## Command reference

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

## RouterOS settings

| Setting | Value |
| --- | --- |
| `routeros.url` | HTTPS URL with the router's DNS name or IP and optional port, such as `https://router.example.net:8443`. Use a name or IP listed in the certificate. |
| `routeros.username` | Dedicated RouterOS account. |
| `routeros.password` | Password for the RouterOS account. Required for commands that connect to MikroTik. |
| `routeros.ca_file` | Optional PEM-encoded CA certificate, such as `certs/iplist-ca.crt`. Relative paths are resolved from the directory containing the TOML file. The system trust store is used when this is omitted. |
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

## Data source

This project uses IPList as its source of IPv4 address ranges. Thanks to rekryt and the IPList contributors for maintaining the service.

- [IPList service](https://iplist.opencck.org/)
- [IPList source code](https://github.com/rekryt/iplist)
