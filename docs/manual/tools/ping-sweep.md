# Ping Sweep

> Find which IPs are in use on a subnet, like `nmap -sn`, with ICMP echo, TCP connect and the ARP table, or send one broadcast ping and list every host that answers.

**Sidebar group:** Troubleshooting · **Works offline:** no (probes the addresses you enter) · **Needs admin rights:** no

## When to use it

- Find free addresses before assigning a static IP, or confirm an address is really unused.
- Inventory what is alive on a VLAN after a change, with MAC and vendor for local hosts.
- Find a device that just booted with an unknown DHCP address on your segment.
- Quickly see who answers a broadcast echo (routers, printers, embedded devices) on the local subnet.

## Quick start

1. Open **Ping Sweep** from the Troubleshooting group.
2. Leave the mode on **Sweep**.
3. Enter a subnet, range or list, for example `192.0.2.0/24`. The count of addresses appears under the field.
4. Keep the default methods (**ICMP echo**, **TCP connect** to `443, 80`, **ARP table**, **Reverse DNS**) or change them.
5. Click **Sweep**. Up hosts appear in the table as they answer; the bar shows progress.
6. When it finishes, read the summary (**N hosts up of M**), untick **Show only up** to see every address, and use **Export** to save the result.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Mode | **Sweep** probes every address; **Broadcast ping** sends one echo to the broadcast address. | Sweep. Broadcast is disabled where it cannot work, with the reason. |
| Subnet, range or list | Addresses to sweep, separated by commas, semicolons, spaces or new lines. | CIDR `192.0.2.0/24` (network and broadcast left out below /31), range `192.0.2.1-50` or `192.0.2.1-192.0.2.50`, single IPv4 or IPv6 addresses. IPv6 subnets and ranges are not supported. At most 65,536 addresses (a /16); above 1,024 (a /22) the count turns amber. |
| ICMP echo | Send an echo request to each IPv4 address. | On. |
| TCP connect | Try a TCP connection to each listed port. An accepted connection or a refusal (RST) both prove the host is up. | On, ports `443, 80`. Up to 8 ports. |
| ARP table | After the sweep, read the OS ARP / neighbor table for MAC, vendor, and hosts that answered ARP but not the probes. | On. |
| Reverse DNS | Look up PTR names for hosts that are up. | On. 1.5 s per lookup, up to 4,096 hosts. |
| Parallel | Hosts probed at the same time. | 128. 1 to 256. |
| Timeout (ms) | Wait for each probe. | 1000. 100 to 10000. |
| Retries | Extra attempts for a host that did not answer. | 1. 0 to 5. |
| Subnet (CIDR) or broadcast address | Broadcast mode: a CIDR (the broadcast address is computed, for example `192.0.2.0/24` gives `192.0.2.255`) or the broadcast address itself. | /16 to /30, or an IPv4 address. |
| Listen (ms) | Broadcast mode: how long to collect replies. | 3000. 500 to 10000. |
| Sweep / Send / Cancel | Start, or stop at any time. Results so far are kept. | |
| Clear all | Puts every field back to its default and removes the results and summary. Disabled while a sweep runs. | |

## Reading the results

The progress line shows probed and up counts and the current phase: **Probing hosts**, **Reading the ARP / neighbor table**, **Looking up hostnames** (or **Listening for replies** in broadcast mode).

The summary line shows **N hosts up of M** (or **N hosts answered** for broadcast), the time taken, **Show only up** (on by default) and **Export**. Notes below it say if the neighbor table could not be read or reverse DNS was cut short.

The table is sorted by IP, numerically:

| Column | Meaning |
|---|---|
| IP | The address. |
| Status | **up** (green) or **no answer**. |
| Answered by | The first method that proved the host up: `icmp`, `tcp/443` (connection accepted), `tcp/80 rst` (refused, so the host is there), `arp` (only answered ARP), or `broadcast`. |
| RTT | Time to that first answer. |
| MAC, Vendor | From the ARP table, for hosts on your local segment. Vendor comes from the bundled IEEE database (see [MAC Vendor Lookup](mac-vendor.md)). |
| Hostname | PTR name, if any. |

Worked example, sweeping `192.0.2.0/28`:

```
6 hosts up of 14
IP            Status     Answered by  RTT      MAC                Vendor          Hostname
192.0.2.1     up         icmp         0.6 ms   02:00:5e:10:00:01  Example Networks gw.example.com
192.0.2.4     up         tcp/443      2.1 ms   02:00:5e:10:00:04
192.0.2.7     up         tcp/80 rst   1.4 ms   02:00:5e:10:00:07                  printer.example.com
192.0.2.9     up         arp                   02:00:5e:10:00:09
192.0.2.11    up         icmp         0.9 ms   02:00:5e:10:00:0b
192.0.2.12    up         icmp         1.2 ms   02:00:5e:10:00:0c
```

`.7` refused port 80, which still proves it is there. `.9` blocked ICMP and both ports but answered ARP, so it is up and on this segment.

Only ARP shows hosts that block every probe, and only on your own segment. Hosts behind a router never show a MAC.

## What the results do and do not tell you

- **"No answer" does not prove an address is free.** A host with a firewall that drops ICMP and the chosen TCP ports, on another subnet, looks the same as an empty address. Add ports the host is likely to have open, or check the gateway's ARP table.
- **ARP entries can be cached.** The OS keeps entries for a while, so a host that just left can still show as `arp`. Entries for your own segment are refreshed by the sweep itself.
- An ICMP unreachable from a router is not counted as up. Only an echo reply from the target is.
- TCP connection attempts open and close a connection without sending data, but they can show in the target's logs and IDS.
- The size limit is 65,536 addresses per sweep. Reverse DNS runs for at most 4,096 up hosts. The table draws the first 2,000 rows; the export has them all.
- **Broadcast ping finds fewer hosts than a sweep.** Windows never answers broadcast echo, Linux ignores it by default (`net.ipv4.icmp_echo_ignore_broadcasts=1`), and routers do not forward directed broadcasts by default. Use it for a fast look at the local segment, not an inventory.

## Online activity and privacy

When you click **Sweep**, each address gets an ICMP echo request (64 bytes) and a TCP connection attempt to each listed port, repeated up to the retry count until one answers. Then the tool reads the local ARP / neighbor table with the OS's own command (`arp -an` on macOS, `ip neigh` on Linux, `Get-NetNeighbor` on Windows) and sends PTR queries for up hosts to your system resolver. In broadcast mode, one ICMP echo goes to the broadcast address. Nothing is sent before you click, and nothing is saved unless you export, or turn on **Keep results between sessions** in [Settings](settings.md#results): then the form, the summary and up to 4,096 rows are saved and come back at the next launch.

## Export and projects

**Export** offers HTML, PDF, Markdown and Plain text, **Redacted...**, and **Add to project**. See [Export and redaction](../export-and-redaction.md). The report has a **Summary** (targets or broadcast address, methods, status, hosts up, time, notes) and a **Hosts up** table with IP, answered by, RTT, MAC, vendor and hostname.

## Platform notes

ICMP uses the same unprivileged probe as [Visual Traceroute](traceroute.md):

- **macOS:** ICMP datagram socket. Broadcast ping works.
- **Linux:** ICMP datagram socket when `net.ipv4.ping_group_range` includes your group; otherwise ICMP falls back to UDP probes (a port unreachable from the target counts as up) and broadcast ping is disabled. The ARP table comes from `ip -j neigh show`.
- **Windows:** ICMP through IcmpSendEcho2, no admin rights. Broadcast ping is disabled because Windows has no unprivileged ICMP socket and IcmpSendEcho returns only the first reply. TCP probes report refusals at once (no SYN retries). The ARP table is read with PowerShell `Get-NetNeighbor`, which takes a second or two.

## Troubleshooting

**"enter a subnet, range or list of IPs".** The field is empty.

**"'...' is not an IP, CIDR or range".** Host names are not accepted; use addresses.

**"too many addresses (..., max 65536, a /16)".** Split the sweep into /16 or smaller pieces.

**"'...': IPv6 subnets and ranges are not supported".** List IPv6 hosts one by one.

**"'...': the range runs backwards".** Put the lower address first.

**"Turn on ICMP echo or TCP connect".** At least one probe method is needed; ARP alone has nothing to trigger it.

**"/31 has no broadcast address" or "/8 is too large for a broadcast echo".** Broadcast mode takes /16 to /30, or a broadcast address.

**Note "neighbor table not read: ...".** The OS command failed or is missing (for example `ip` on a minimal Linux). Probe results are still valid; MAC and vendor are missing.

**Every host shows `no answer`.** Check the route to that subnet with [Visual Traceroute](traceroute.md), and try adding TCP ports the hosts are likely to have open (22, 3389, 445).

## Related tools

- [Port Scanner](port-scanner.md) to see what is open on the hosts you found.
- [MAC Vendor Lookup](mac-vendor.md) for more about a MAC address.
- [Subnet Calculator](subnet-calculator.md) to plan the ranges to sweep.
- [SNMP Sweep](snmp-sweep.md) to find SNMP-managed devices in the same range.
- [Connectivity Monitor](conn-monitor.md) to keep pinging a host and log failures to a file.
