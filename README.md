# mikrotik-iplist-manager

A command-line tool for Linux that builds an IPv4 destination address list from selected IPList categories and maintains it on MikroTik as `iplist-vpn`. RouterOS can use this list as a destination match in separately configured policy-based routing (PBR) rules.

## Planned commands

| Command | Description |
| --- | --- |
| `categories` | List the categories available from IPList. |
| `status` | Show enabled categories and verify the address list on MikroTik. |
| `enable <category> [<category> ...]` | Fetch newly enabled categories and rebuild the combined list. |
| `disable <category> [<category> ...]` | Rebuild the combined list from cached data for the remaining categories. |
| `disable --all` | Remove all entries managed by the tool. |
| `preview` | Show proposed changes without writing to MikroTik. |
| `sync` | Fetch fresh data for all enabled categories and update the list. |

Run commands on demand. Each `enable` or `disable` invocation can process multiple categories together. A destination stays in the list as long as it belongs to at least one enabled category.

## Address-list updates

The tool combines IPv4 networks and reduces the number of CIDR entries while preserving the exact set of covered addresses. Before applying changes, it validates the input and saves a snapshot of the managed entries. It updates only the entries it owns in `iplist-vpn`. [IPList data source](https://github.com/rekryt/iplist)
