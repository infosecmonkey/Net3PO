# Cisco FTD Command Builder

> Build Cisco Secure Firewall Threat Defense (FTD) CLI troubleshooting commands from validated inputs, with the FortiOS equivalent shown for each area.

**Sidebar group:** Cisco · **Works offline:** yes (nothing is sent unless you click Send to SSH) · **Needs admin rights:** no

## When to use it

- You know the FortiOS way (debug flow, sniffer, session list) and need the FTD equivalent: `packet-tracer`, `capture ... trace`, `show conn`.
- You want ingress and egress captures with matching names, ready to compare pre and post NAT.
- You need a crypto debug limited to one peer, or a quick packet-tracer that brings a site-to-site tunnel up.
- You keep a personal library of FTD commands you run often.

**Draft command set.** The commands come from a FortiOS to FTD mapping (FTD 7.x) that is still being validated on real devices. The panel says so at the top. Check each command against your version before running it in production.

## Quick start

1. Open an SSH session to the FTD in the [SSH](ssh.md) tool if you want to send commands directly.
2. Pick an area tab: Session, Debug Flow, Capture, Ping / Traceroute, VPN, HA, Routing, Performance, or Saved.
3. Fill in the fields and tick the commands you want. Interfaces are **nameif** values such as `inside` and `outside`.
4. Watch the **Command** box update. An invalid field is highlighted and its error replaces the command.
5. Click **Copy**, **Send to SSH**, **Save .txt**, or **Save for later**.

## Inputs and options

### Shared parts of every tab

The FortiOS equivalent line, the notes, the amber warnings, the `# Caution` highlighting and the command box work as in the [Cisco IOS Command Builder](cisco-ios-builder.md#shared-parts-of-every-tab). Save .txt uses `cisco-ftd-<tab>.txt`.

**CLI contexts.** Most commands run at the FTD CLISH prompt (`>`). Commands that need the Lina CLI (exporting a capture, crypto, failover and routing debugs, forced failover) come after a `# Run in Lina: system support diagnostic-cli, then enable` note. The builder does not type those two commands for you because `enable` prompts for a password: enter the Lina CLI yourself first, then send or paste. Leave it with Ctrl+A then D.

### Session

**Source IP**, **Destination IP** and **Port** build one `show conn address ... address ... port ...` line, with **Detail** (on) and **Long**. Also: connection count, `show xlate` (or `show xlate local <src>`), translation count, `show flow-offload flow` (offload-capable platforms), and Caution-marked **Clear matching connections** and **Clear translations for source**. Both clears need a source IP so they never hit every user.

### Debug Flow

| Option | What it builds |
|---|---|
| packet-tracer | `packet-tracer input <nameif> tcp\|udp <src> <sport> <dst> <dport> [detailed]` or `icmp <src> <type> <code> <dst>`. Needs interface, source and destination; TCP and UDP need a destination port. Source port defaults to 12345, ICMP type 8, code 0. |
| Trace real traffic | `capture <name> interface <nameif> trace detail match ip <A> <B>`; the stop block shows the capture and the trace for **Trace packet number** (default 1). |
| system support trace, firewall-engine-debug | Interactive Lina + Snort and Snort-only verdict tools. Ctrl+C stops them. |
| ASP drop counters, ASP drop capture | `show asp drop`, and an `asp-drop` capture read in the stop block. |
| Clear ASP drop counters | `clear asp drop`, marked Caution. |
| Remove captures when finished | Adds `no capture ...` to the stop block. On by default. |

### Capture

| Field | What it means | Default |
|---|---|---|
| Capture name | The egress capture is named `<name>-OUT`. | CAP |
| Ingress interface, Egress interface | nameif values. The egress capture matches the destination only, since NAT may change the source. | |
| Host A, Host B | `match ip host A host B` is bidirectional. Neither set means `any any`. | |
| Buffer (bytes), Circular buffer | 1,534 to 1,073,741,824 bytes. | |
| Show detail, Show hex dump | Extra views in the stop block. | Off |
| Copy to disk0 as .pcap | `copy /pcap capture:<name> disk0:<name>.pcap` (Lina CLI). The file is under `/mnt/disk0/` in expert mode. | Off |
| Snort-side capture | `capture-traffic`, which prompts for the domain and tcpdump options. | Off |
| Remove capture when finished | `no capture <name>` (and `-OUT`). | On |

### Ping / Traceroute

**Ping type**: ICMP from a data interface (`ping [interface <nameif>] <dst>`), TCP (`ping tcp [interface <nameif>] <dst> <port>`), or management (`ping system <dst>`). Repeat, size (not for TCP) and timeout are optional. **Traceroute** adds `traceroute <dst> [source <nameif>]`.

### VPN

**Peer IP** and **IKE version**. Ticks: `show vpn-sessiondb summary`, site-to-site sessions (`detail l2l filter ipaddress <peer>` when a peer is set), IKE SAs (optional detail), IPsec SAs and counters, a packet-tracer through the tunnel (inside nameif, local and remote protected hosts, TCP port default 443), the crypto debug (level 1 to 255, default 127; scoped with `debug crypto condition peer` when a peer is set, otherwise marked Caution), and **Reset this peer** (`vpn-sessiondb logoff ipaddress <peer> noconfirm` and `clear crypto ipsec sa peer <peer>`, needs a peer, marked Caution).

### HA

Failover pair: `show failover` (on), state, history (on), interfaces, `show running-config failover`, `show high-availability config`, a failover debug (keywords pending validation), and **Force role change** (on the active unit: `no failover active`; on the standby: `failover active`), marked Caution. Clustering: info, health, history, connection count.

### Routing

**Destination IP**, **Virtual router** (applies to `show route`), **BGP neighbor**. Ticks: routing table, route for destination, summary, `show asp table routing`, BGP summary, neighbor detail, advertised and received routes, BGP entry for the destination, OSPF neighbors, interfaces and database, `show policy-route`, and Lina debugs for BGP events and OSPF adjacency.

### Performance

CPU usage, detailed and system; memory and memory detail; perfmon, traffic, connection and translation counts, resource usage; interface detail (needs **Interface**), rates and overruns for all interfaces, ASP drops, blocks; Snort statistics and `show asp inspect-dp snort`; and `top` in expert mode (Linux shell, q exits).

### Saved

As in the Fortinet builder. Export shown defaults to `cisco-ftd-commands.txt`.

## Reading the results

Plain FTD CLI, one command per line, with `#` notes for sections, `# Caution:` blocks and the `# When finished` block.

Worked example. Debug Flow with interface `inside`, source `192.0.2.10`, destination `198.51.100.7`, destination port `443`, packet-tracer detailed:

```
# Synthetic packet (proves policy, not that the real packet arrived)
packet-tracer input inside tcp 192.0.2.10 12345 198.51.100.7 443 detailed
```

## What the results do and do not tell you

- packet-tracer is synthetic: it proves policy, not that the real packet arrived. Use the trace capture for real traffic.
- If Lina says ALLOW and traffic still fails, the verdict is likely in Snort.
- The builder checks syntax only. It does not know your FTD version, platform or manager (FMC, cdFMC, FDM).
- The command set is a draft pending validation on real devices.

## Online activity and privacy

The builder runs locally and sends nothing by itself. **Send to SSH** types into a session you opened in the [SSH](ssh.md) tool. Saved commands are stored locally (`cisco_ftd_saved_commands`). See [Privacy](../privacy.md).

## Export and projects

**Save .txt** saves the current command; the Saved tab exports plain text. No report export or "Add to project".

## Platform notes

No differences between macOS, Windows and Linux.

## Troubleshooting

**The command box shows an error.** Typical messages: "enter the ingress interface (nameif)", "enter the destination port", "enter a source address to scope clear conn", "enter the peer address to scope the reset", "must be a whole number from 1534 to ...".

**A Lina command fails with "Invalid input".** It needs the Lina CLI. Run `system support diagnostic-cli` and `enable` first.

## Related tools

- [Cisco IOS Command Builder](cisco-ios-builder.md)
- [PAN-OS Command Builder](panos-builder.md)
- [Fortinet Command Builder](forti-builder.md)
- [SSH](ssh.md)
