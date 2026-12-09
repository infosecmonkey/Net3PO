# Cisco IOS Command Builder

> Build Cisco IOS and IOS-XE troubleshooting command sets from validated inputs, with the FortiOS equivalent shown for each area.

**Sidebar group:** Cisco · **Works offline:** yes (nothing is sent unless you click Send to SSH) · **Needs admin rights:** no

## When to use it

- You know the FortiOS command for a job (session list, debug flow, sniffer) and need the IOS or IOS-XE way to do the same thing.
- You need a correct Embedded Packet Capture or IOS-XE packet trace, with the stop and clean-up commands, during an outage.
- You want a scoped crypto debug (`debug crypto condition peer`) for one IPsec peer, not every tunnel.
- You keep a personal library of IOS commands you run often.

**Draft command set.** The commands come from a FortiOS to IOS mapping that is still being validated on real devices. The panel says so at the top. Check each command against your release (for example with `?`) before running it in production.

## Quick start

1. Pick the **Platform**: IOS-XE router (ISR, ASR, Catalyst 8000), Catalyst 9000 switch, or Classic IOS 15.x. Fields and commands change to match.
2. Pick an area tab: Session, Debug Flow, Capture, Ping / Traceroute, VPN, HA, Routing, Performance, or Saved.
3. Read the **FortiOS equivalent** line under the description to confirm you are in the right place.
4. Fill in the fields and tick the commands you want. Blank optional fields are left out.
5. Watch the **Command** box update. An invalid field is highlighted and its error replaces the command.
6. Click **Copy**, **Send to SSH**, **Save .txt**, or **Save for later**.

Input in every tab is kept when you switch tabs or tools.

## Inputs and options

### Shared parts of every tab

| Part | What it does |
|---|---|
| FortiOS equivalent | The FortiOS command(s) this area replaces. Reference only. |
| Notes (bulleted, below the form) | Key caveats for the area, such as "`clear ip nat translation *` affects every user". Some depend on the platform. |
| Amber notes | Warnings for what you ticked, for example an unscoped debug. |
| Command box | Same as the [Fortinet Command Builder](forti-builder.md#shared-command-box): Copy, Send to SSH (skips `#` notes, holds back the `# When finished` block until **Send stop**), Save .txt (`cisco-ios-<tab>.txt`), Save for later. |

Disruptive commands (clears, CPU-heavy debugs, role changes) are placed under a `# Caution: <reason>` note and highlighted in amber in the command box. **Send to SSH** sends them like any other line, so review them first.

Configuration lines (ACLs for captures and debugs) are wrapped in `configure terminal` and `end`.

### Session

IOS has no universal session table: state lives in NAT, Zone-Based Firewall (ZBFW) or the NetFlow cache.

| Field | What it means |
|---|---|
| Source / inside local IP | Filters NAT output (`| include`), ZBFW sessions (IOS-XE `source-address`) and the NetFlow cache. |
| NAT VRF | Adds `vrf <name>` to the NAT translation commands. |
| Flow monitor name | Needed for **NetFlow cache**. |
| NAT translations, Translations verbose, NAT statistics | `show ip nat translations` variants and `show ip nat statistics`. |
| ZBFW sessions, ZBFW zone-pair stats | IOS-XE: `show policy-firewall sessions platform` and `stats zone-pair`. Classic: `show policy-map type inspect zone-pair sessions`. |
| Clear one translation | `clear ip nat translation inside <inside global> <inside local>`. Needs both addresses. |
| Clear all NAT translations, Clear ZBFW sessions | Unscoped clears, marked Caution. |

### Debug Flow

- **IOS-XE router**: QFP packet trace. **Host or prefix to trace** (required; a bare host becomes /32), **Direction** (both, ingress, egress), optional **Interface**, **Packets to record** (16 to 8192, default 128), **FIA trace** (on), **Clear old conditions first** (on), **Clean up when finished** (on). The `# When finished` block stops the trace and shows the summary, packet 0, statistics and QFP drops.
- **Classic IOS**: `debug ip packet` scoped by an ACL. **Source IP** (required), **Destination IP**, **ACL number** (100 to 199 or 2000 to 2699, default 199), **Detail**. The debug line is marked Caution. Clean up removes the ACL.
- **Catalyst 9000**: no validated workflow in this draft; the tab says so and points to the Capture tab.

### Capture

Embedded Packet Capture.

| Field | What it means | Default |
|---|---|---|
| Capture name | Letters, digits, `. _ - :`. Classic IOS uses it as the buffer name and `<name>-PT` as the capture point. | CAP |
| Interface, Direction | Where to capture, both / in / out. | both |
| Capture on control-plane instead | IOS-XE and Cat9k: traffic to and from the device itself. | Off |
| Host A, Host B | Traffic to match. Neither set means `match any`. | |
| Match | IOS-XE / Cat9k: ACL (both directions, creates the named ACL) or Inline (`match ipv4`, one direction). | ACL |
| ACL name / ACL number | The ACL to create. Pick one that is not in use. | CAP-ACL / 199 |
| Buffer (MB) / Buffer (KB), Circular buffer | IOS-XE (1 to 100 MB) or classic (256 to 102,400 KB). | 10 MB / 2048 KB, on |
| Show decoded packets | Adds the `detailed` view. | Off |
| Export to .pcap | IOS-XE: `export bootflash:<name>.pcap`. Cat9k: `file location flash:<name>.pcap`. | On |
| Remove capture when finished | `no monitor capture <name>` and removes the ACL it created. | On |
| TFTP server for the .pcap | Adds the `copy ... tftp://` (or classic `export tftp://`) line. | |

### Ping / Traceroute

`ping [vrf V] <destination> [source S] [repeat N] [size B] [timeout T] [df-bit]` and `traceroute [vrf V] <destination> [source S] [numeric]`. Destination: IPv4, IPv6 or host name. Source: an IP or an interface name such as `Loopback0`. Size 36 to 18,024, repeat 1 to 100,000. DF bit is IPv4 only.

### VPN

**Peer IP**, **IKE version** (IKEv2, IKEv1, both) and **Tunnel interface**. Ticks: crypto session status (with `remote <peer> detail` when a peer is set), phase 1 SAs (optional detail), phase 2 SAs and counters, config sanity (crypto map, IKEv2 profile, IPsec profile), crypto debug, and **Reset this peer** (`clear crypto session remote` and `clear crypto sa peer`, needs a peer, marked Caution). With a peer, the debug starts with `debug crypto condition peer ipv4 <peer>` and the stop block resets the condition; without one it is marked Caution.

### HA

Grouped by design: HSRP / VRRP (with an interface for `show standby <if>` and an optional event debug), stateful redundancy groups on IOS-XE (group 1 or 2: all, detail, control and data interfaces, faults, and a Caution-marked forced role change whose syntax is pending validation), and chassis / supervisor / stack (`show redundancy`, states, switchover history, `show switch`, and `show stackwise-virtual` on Cat9k).

### Routing

**Destination IP**, **Source IP** (for exact-route), **VRF** (applies to route and CEF lookups) and **BGP neighbor**. Ticks cover the routing table, route for destination, summary, `show ip cef <dst> detail`, `show ip cef exact-route <src> <dst>`, BGP summary, neighbor detail, advertised, received (needs soft-reconfiguration inbound) and accepted routes, BGP entry for the destination, OSPF neighbors, interfaces and database, route maps and PBR, and debugs (BGP updates for the neighbor, OSPF adjacency, and `debug ip routing`, marked Caution).

### Performance

CPU by process, busy processes only, CPU history, memory by process and statistics, platform resources and control processor (IOS-XE family), QFP utilization, drops and queues (IOS-XE routers), interface detail and controllers (need **Interface**), rates and errors for all interfaces, error counters (switches), and `show buffers` (classic).

### Saved

Same as the Fortinet builder's Saved tab: search, Export shown (`cisco-ios-commands.txt`), Delete all (click twice), and per-item Copy, Export, Edit, Delete.

## Reading the results

Plain IOS CLI, one command per line. `#` lines are notes: section headings, `# Caution: ...` before disruptive commands, and `# When finished, ...:` before the commands to run after you reproduce the problem.

Worked example. IOS-XE router, Capture tab, Host A `192.0.2.10`, Host B `198.51.100.7`, interface `GigabitEthernet0/0/1`, defaults otherwise:

```
configure terminal
ip access-list extended CAP-ACL
 permit ip host 192.0.2.10 host 198.51.100.7
 permit ip host 198.51.100.7 host 192.0.2.10
end
monitor capture CAP interface GigabitEthernet0/0/1 both
monitor capture CAP access-list CAP-ACL
monitor capture CAP buffer size 10 circular
monitor capture CAP start

# When finished, stop the capture and review:
monitor capture CAP stop
show monitor capture CAP buffer brief
monitor capture CAP export bootflash:CAP.pcap
no monitor capture CAP
configure terminal
no ip access-list extended CAP-ACL
end
```

## What the results do and do not tell you

- The builder checks syntax only (addresses, ports, ranges, names). It does not know which commands your platform, release or license supports.
- The command set is a draft pending validation on real devices.
- Debugs and packet traces consume CPU. Keep them scoped and use the stop block.
- ACLs created for a capture or debug are appended to an existing ACL with the same name or number. Pick an unused one.

## Online activity and privacy

The builder runs locally and sends nothing by itself. **Send to SSH** types the command into a session you opened in the [SSH](ssh.md) tool. Saved commands are stored on this computer in the app data folder (`cisco_ios_saved_commands`). See [Privacy](../privacy.md).

## Export and projects

**Save .txt** saves the current command. The Saved tab exports plain text with comment headers. There is no report export or "Add to project".

## Platform notes

No differences between macOS, Windows and Linux.

## Troubleshooting

**The command box shows an error instead of a command.** A field is invalid and highlighted. Typical messages: "is not an IPv4 address", "enter a host or prefix to trace", "enter the interface to capture on", "extended ACL numbers are 100 to 199 or 2000 to 2699", "enter the peer address to scope the reset", "turn on Export to .pcap to copy the file".

**"Tick at least one command" is shown.** Nothing is selected, or the selected command needs a field you left blank.

**Send to SSH stops at `copy`.** IOS asks for confirmation. Answer the prompt in the SSH tab.

## Related tools

- [Cisco FTD Command Builder](cisco-ftd-builder.md)
- [PAN-OS Command Builder](panos-builder.md)
- [Fortinet Command Builder](forti-builder.md)
- [SSH](ssh.md)
- [PCAP Inspector](pcap-inspector.md)
