# Config Templates

> Render a Jinja template once per row of CSV, YAML or JSON variables to build one config per device, with common variables shared by every row and network filters for masks, wildcards and host addresses.

**Sidebar group:** Automation · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Build the same switch, router or firewall config for many sites or devices from a spreadsheet.
- Turn a list of subnets into ACL lines with wildcards, or FortiGate address objects with netmasks.
- Reuse Jinja templates you already have from Ansible: the common `ipaddr` queries work.

## Quick start

1. Type a template, open a `.j2` file, or pick one from **Examples**.
2. Paste the rows: a CSV whose first line names the columns, or a YAML or JSON list with one object per device.
3. Put values shared by every device (NTP, syslog, DNS) in **Common variables** as YAML or JSON.
4. Pick a row on the left of **Output** to see its config. **Copy** it, **Save each to a folder** (one file per row) or **Save combined**.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Template | Jinja: `{{ variable }}`, `{% for %}`, `{% if %}`, filters, macros. | Empty |
| Rows | CSV with a header row, or a YAML or JSON list of objects. YAML and JSON can hold nested lists, such as the VLANs on each switch. Empty CSV cells are treated as missing. | CSV |
| Common variables | A YAML or JSON object with values for every row. A row's own value wins. | Empty |
| Strict | Fail a row that uses a variable it does not have, and say which line. Off renders it blank. | On |
| Trim block lines | Drop the line breaks and indentation around `{% %}` tags so loops do not leave blank lines. | On |
| File name for each row | A small template such as `{{ hostname }}.conf`. Left empty, the `hostname`, `name` or `device` column is used. Names are cleaned of folders and characters files cannot have; duplicates get `-2`, `-3`. | Empty |
| Separator | The line between configs in the combined file and **Copy all**; `{name}` is the file name. | `! ===== {name} =====` |

## Filters

Network filters take an address with a prefix (`10.1.1.5/24`), an address and mask (`10.1.1.5 255.255.255.0`) or a bare address, IPv4 or IPv6.

| Filter | `10.1.1.5/24` gives |
|---|---|
| `address` | `10.1.1.5` |
| `netmask` | `255.255.255.0` |
| `wildcard` (or `hostmask`) | `0.0.0.255` |
| `network` | `10.1.1.0` |
| `broadcast` | `10.1.1.255` |
| `prefixlen` | `24` |
| `cidr` | `10.1.1.0/24` |
| `nthhost(1)` | `10.1.1.1` (`nthhost(-2)` gives `10.1.1.254`) |

Ansible style: `ipaddr` with no query returns the value if it is an address and `False` if not. Queries: `address`, `network`, `netmask`, `hostmask`, `broadcast`, `prefix`, `size`, `network/prefix` (or `subnet`), `host/prefix`, `network netmask`, `network wildcard`, `private`, `public`, `ipv4`, `ipv6`, and a number for the nth address with its prefix (`ipaddr(1)` gives `10.1.1.1/24`). The test `is ip` checks a value.

Other useful built-in filters: `split(";")` for a list in one CSV cell, `default("x")`, `upper`, `lower`, `replace`, `join`, `length`, `tojson`. A column whose name is not a valid variable name (`mgmt ip`) is read with `row["mgmt ip"]`. `_index` is the row number.

## Reading the results

- **Variables:** each variable the template reads; red ones are not in the rows or the common variables. **Not used** lists data the template ignores, which often means a typo.
- **Output:** one entry per row with its file name; rows that failed are red and show the error and template line.
- A template syntax error is shown above everything, with its line marked in the editor's gutter.

## Library and files

- **Save to library** keeps the template and its file name pattern in the app, under the name you type. Saving with the same name updates it.
- **Download CSV template** (or YAML or JSON, following the Rows format) saves a file whose columns are the variables the template reads, in order of first use, without the ones set in Common variables. Fill it in a spreadsheet and open it as the rows.
- **Open .j2** and **Save .j2** read and write template files. **Open file** next to Rows or Common variables reads CSV, YAML or JSON; the rows format follows the file extension.
- **Save each to a folder** lists any files that already exist and asks whether to overwrite them or keep them and save only the new ones.

## Limits

Templates up to 512 KB, rows up to 10 MB and 5,000 rows, 2 MB of output per row and 64 MB in total. A template that runs too long (an endless or very large loop) is stopped and that row fails.

## Online activity and privacy

None. Rendering happens on this computer and nothing is sent to a device.

## Platform notes

Works the same on macOS, Windows and Linux.

## Troubleshooting

- **"Undefined value" in strict mode:** the row has no value for that variable, or the cell is empty. Fill it, add it to Common variables, or use `{{ var | default("x") }}`.
- **Blank lines around loops:** turn on **Trim block lines**, or use `{%-` and `-%}`.
- **"is not an address or network":** a network filter got text that is not an address, such as an empty cell in lenient mode.
- **The examples:** they show the syntax. Check the commands against your devices and software versions before use.

## Related tools

- [Cloud CIDR Planner](cidr-planner.md): export a plan as CSV and use it as the rows.
- [Subnet Calculator](subnet-calculator.md)
