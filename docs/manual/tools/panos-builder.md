# PAN-OS Command Builder

> Build Palo Alto Networks PAN-OS troubleshooting command sets from validated inputs, with the FortiOS equivalent shown for each area.

**Sidebar group:** Palo Alto Networks · **Works offline:** yes (nothing is sent unless you click Send to SSH) · **Needs admin rights:** no

## When to use it

- You know the FortiOS command and need the PAN-OS one: `show session all filter`, packet-diag flow logging, multi-stage dataplane captures.
- You want a packet-diag filter with the return direction, the stop commands and the clean-up, without typos.
- You troubleshoot an IPsec tunnel to a FortiGate and need IKE status, logs and the IKE packet capture.
- You work on boxes with either the legacy routing engine or the Advanced Routing Engine (ARE).

**Draft command set.** The commands come from a FortiOS to PAN-OS mapping (PAN-OS 10.2 / 11.x) that is still being validated on real devices. The panel says so at the top. Check each command against your version before running it in production.

## Quick start

1. Pick an area tab: Session, Debug Flow, Capture, Ping / Traceroute, VPN, HA, Routing, Performance, or Saved.
2. Fill in the fields and tick the commands you want.
3. Watch the **Command** box update. An invalid field is highlighted and its error replaces the command.
4. Click **Copy**, **Send to SSH**, **Save .txt**, or **Save for later**.

## Inputs and options

### Shared parts of every tab

The FortiOS equivalent line, the notes, the amber warnings, the `# Caution` highlighting and the command box work as in the [Cisco IOS Command Builder](cisco-ios-builder.md#shared-parts-of-every-tab). Save .txt uses `panos-<tab>.txt`.

Pagers and live views (`less`, `tail follow yes`, `tcpdump`, `show system resources follow`) are placed last in their block, because anything sent after them is typed into the pager. Press q or Ctrl+C to leave them.

### Session

Filter fields build one inline filter: **From zone**, **To zone**, **Source IP**, **Destination IP**, **Destination port**, **IP protocol** (0 to 255), **Application**, **Security rule** (may contain spaces; quoted). Ticks: list matching sessions (`show session all filter ...`, or `show session all` with no filter), session table summary, session detail by **Session ID**, and Caution-marked **Clear session by ID** and **Clear sessions matching the filter** (needs at least one filter).

### Debug Flow

| Option | What it builds |
|---|---|
| Global drop counters | `show counter global filter delta yes severity drop`. Safe in production. On by default. |
| Security / NAT policy match test | `test security-policy-match` / `test nat-policy-match` with optional zones, source, destination, protocol (default 6) and destination port. Config lookup only. |
| Flow basic logging | Packet-diag filter (one `match` per direction with **Match return direction too**), `show setting`, then `set log feature flow basic` and `set log on`, marked Caution. The stop block turns logging off, aggregates the logs, optionally clears packet-diag, and opens `less mp-log pan_packet_diag.log`. |
| Counters for the filter | `show counter global filter packet-filter yes delta yes`, run after reproducing. |
| Clear packet-diag first / when finished | `debug dataplane packet-diag clear all` (and `clear log log` before logging). On. |

Packet-diag options need a source or destination, so the dataplane never logs everything.

### Capture

| Field | What it means | Default |
|---|---|---|
| Host A, Host B, Destination port | Packet-diag filter, with the return direction. With no host the capture is unfiltered and marked Caution. | |
| File name prefix | Prepended to the stage files, for example `case1-` gives `case1-rx.pcap`. | |
| Stages | receive (`rx.pcap`), firewall (`fw.pcap`), transmit (`tx.pcap`), drop (`drop.pcap`). | rx, tx, drop |
| View the first stage on box | `view-pcap filter-pcap <file>`. | On |
| TFTP export to, SCP export to | One export line per stage file, run in operational mode after the capture stops: `tftp export filter-pcap from <file> to <server>` and `scp export filter-pcap from <file> to <user>@<host>:<path>`. SCP prompts for the remote password. | |
| SCP remote port | Shown once SCP export is set. Adds `remote-port <port>` to each `scp export` line, for an SSH server not on 22. | Empty (22) |
| tcpdump on the management interface | `tcpdump [filter "host <ip>"]`; Ctrl+C stops it; `view-pcap mgmt-pcap mgmt.pcap` is in the stop block, followed by `tftp export mgmt-pcap` or `scp export mgmt-pcap` lines when an export target is set. Management plane only. | Off |

### Ping / Traceroute

`ping source <ip> [count N] [size B] [do-not-fragment] host <dst>` and `traceroute source <ip> host <dst>`. Without a source both go out the management interface; the tab warns and adds a note. IPv4 only.

### VPN

**IKE gateway**, **IPsec tunnel**, **Tunnel ID**. Ticks: IKE SAs, IPsec SAs, flow counters (`show vpn flow tunnel-id <n>`), gateway config, initiate IKE / IPsec SA (`test vpn ...`), IKE debug (`debug ike global on debug`, returned to `normal` in the stop block), IKE packet capture (viewed in the stop block), **IKE log** (none, `less`, or `tail follow yes`), and Caution-marked clears of the IKE and IPsec SAs.

### HA

State, all HA details (on), state synchronization, link and path monitoring, control link statistics, HA system log, `ha_agent.log`, and Caution-marked state changes: push running config to the peer, suspend this unit, make it functional.

### Routing

**Routing engine** decides the syntax. If ARE is enabled, the legacy `show routing` commands return no data.

- **Legacy**: routing table, routes to destination, static routes, FIB, summary, `test routing fib-lookup virtual-router <vr> ip <dst>`, BGP summary, peers (optional **BGP peer name**), loc-rib, rib-out, OSPF neighbors and interfaces, `routed.log`.
- **Advanced Routing Engine**: routing table, FIB, `test advanced-routing fib-lookup logical-router <lr> ip <dst>`, BGP peer status and routes, OSPF neighbors.

**Virtual / logical router** defaults to `default`.

### Performance

MP resources, DP resource monitor (overall, per second for the last **Seconds**, per minute for the last **Minutes**, ingress backlogs), session info, drop counters, interface counters and detail (need **Interface**, for example `ethernet1/1`), DP memory pools, disk space, and the live MP view (`show system resources follow`), placed last.

### Saved

As in the Fortinet builder. Export shown defaults to `panos-commands.txt`.

## Reading the results

Plain PAN-OS CLI, one command per line, with `#` notes for sections, `# Caution:` blocks and the `# When finished` block.

Worked example. Capture tab, Host A `192.0.2.10`, Host B `198.51.100.7`, receive stage only, view on box, TFTP to `192.0.2.50`, clean-up off:

```
debug dataplane packet-diag clear all
debug dataplane packet-diag set filter match source 192.0.2.10 destination 198.51.100.7
debug dataplane packet-diag set filter match source 198.51.100.7 destination 192.0.2.10
debug dataplane packet-diag set filter on
debug dataplane packet-diag set capture stage receive file rx.pcap
debug dataplane packet-diag set capture on

# When finished, stop the capture and export:
debug dataplane packet-diag set capture off
view-pcap filter-pcap rx.pcap
tftp export filter-pcap from rx.pcap to 192.0.2.50
```

## What the results do and do not tell you

- `test security-policy-match` is a config lookup; it does not prove the packet reached the firewall.
- Dropped traffic usually creates no session; use the global drop counters.
- Offloaded sessions may not appear in dataplane captures on hardware platforms.
- The builder checks syntax only, and the command set is a draft pending validation on real devices.

## Online activity and privacy

The builder runs locally and sends nothing by itself. **Send to SSH** types into a session you opened in the [SSH](ssh.md) tool. Saved commands are stored locally (`panos_saved_commands`). See [Privacy](../privacy.md).

## Export and projects

**Save .txt** saves the current command; the Saved tab exports plain text. No report export or "Add to project".

## Platform notes

No differences between macOS, Windows and Linux.

## Troubleshooting

**The command box shows an error.** Typical messages: "set a source or destination: packet-diag without a filter loads the dataplane", "pick at least one capture stage", "set at least one filter; an unfiltered clear drops every session", "enter the IKE gateway name", "use user@host:/path".

**Commands after `less` or `tail` did not run.** They were typed into the pager. Press q (or Ctrl+C) and send the rest.

## Related tools

- [Cisco IOS Command Builder](cisco-ios-builder.md)
- [Cisco FTD Command Builder](cisco-ftd-builder.md)
- [Fortinet Command Builder](forti-builder.md)
- [SSH](ssh.md)
