# SNMP Trap Receiver

> Collect SNMP v1, v2c and v3 traps and v2c informs on a UDP port, with MIB names, and see why a trap was rejected.

**Sidebar group:** Discovery and SNMP · **Works offline:** yes on the local network (it only listens while running) · **Needs admin rights:** only to bind a port below 1024, such as 162, on Linux (see Platform notes)

## When to use it

- Check that a switch, firewall or UPS actually sends traps, and what they contain, before pointing it at the NMS.
- Find out why the NMS ignores a device's traps: wrong community, wrong SNMPv3 user, password, auth protocol or cipher.
- Watch link up/down, reboots (coldStart, warmStart) and authentication failures during a change window.
- Test that traps pass through a firewall or NAT between a site and the collector.

## Quick start

1. Leave **UDP port** at `162`, or pick a port above 1024 (for example `1162`) and point the devices at it.
2. To restrict v1/v2c, enter the accepted communities in **Accepted communities**, separated by commas. Leave it empty to accept any.
3. For SNMPv3, click **Show SNMPv3 users** and **Add user**: username, auth protocol and password, privacy protocol and password, as configured on the device.
4. Click **Start**. The status line shows the port and this computer's addresses to point devices at.
5. Click **Send test trap** to check the listener. A coldStart trap from `127.0.0.1` with `sysDescr.0 = Net3PO test trap` appears.
6. Click a row to see its varbinds. Use **Problems only** and **Filter** to narrow the list, **Export** to save it.

The receiver keeps running while you use other tools. Click **Stop** to close the port.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| UDP port | Port to listen on, IPv4 and (where available) IPv6. | 162; 1 to 65535 |
| Accepted communities | v1/v2c communities to accept. Others are listed as rejected. | Empty (any community) |
| SNMPv3 users | Username, auth (MD5, SHA, SHA-224 to SHA-512) and password, privacy (DES, AES, AES-192, AES-256) and password. Passwords must be at least 8 characters. | None |
| Load MIB | Import a MIB file into the MIB library shared with the [MIB Browser](mib-browser.md) and SNMP Walk. Named INTEGER values show as `name(n)`. | Built-in MIB-II and SNMPv2 trap names |

No engine ID is needed: the sender's engine ID, boots and time are read from each v3 trap, and keys are derived for that engine.

## Reading the results

**Table**, newest first:

- **Ver**: `v1`, `v2c`, `v2c inform` or `v3`.
- **Community / user**: the community (v1/v2c) or the USM user (v3).
- **Trap**: the trap name from the MIB, else its OID. v1 traps are shown with their SNMPv2 equivalent (RFC 3584): generic traps as `coldStart`, `linkDown` and so on, enterprise-specific traps as `<enterprise>.0.<specific>`.
- **Uptime**: the sender's sysUpTime.
- **Status**: `ok`, `acked` (a v2c inform that was answered) or `rejected`. Hover or open the row for the reason.

**Row details**: the trap OID; for v1 the enterprise, agent address and generic/specific numbers; for v3 the security level and engine ID; then each varbind with its name, type and value.

**Rejection reasons**:

- `community not in the accepted list`: the community does not match. The trap is still decoded so you can see who sent it.
- `unknown SNMPv3 user "x"`: add the user.
- `security level mismatch`: the sender uses, for example, authPriv while the user is set up for authNoPriv.
- `authentication failed: wrong auth password or protocol`: the HMAC does not match.
- `decryption failed: wrong privacy password or cipher`.
- `v3 informs are not acknowledged yet`: send v3 traps, or v2c informs.

## What the results do and do not tell you

- A trap that never arrives is not listed. Check the device's trap host and port, routes, ACLs and the host firewall.
- Informs are retried by the sender until acknowledged. v2c informs are acknowledged here; v3 informs are not yet, so the sender will retry them.
- More than 200 traps per second are counted but not shown.

## Online activity and privacy

The receiver only listens on the port you choose, while running, and answers v2c informs. **Send test trap** sends one packet to `127.0.0.1`. Communities and v3 passwords are held in memory only. With "Keep results between sessions" on, received traps (without communities), the port and the v3 user names and protocols are saved, never passwords.

## Export and projects

**Export** gives a per-source count and the trap list with varbinds and status, as HTML, PDF, Markdown or text, or adds it to a project. Communities are left out.

## Platform notes

- **Linux:** port 162 needs the low-port capability. Grant it to the app binary only (`sudo setcap cap_net_bind_service=+ep <path to app>`), or click **Use port 1162 (no admin needed)** and point devices at 1162.
- **macOS and Windows:** port 162 normally binds without admin rights. The firewall may ask once to allow incoming connections.
- If another trap receiver (snmptrapd, an NMS) holds the port, the panel says it is in use.

## Troubleshooting

- **Test trap shows but device traps do not:** the device is not sending to this address and port, or something in the path drops UDP. Check the device's trap host, source interface and VRF, and the host firewall.
- **Every v3 trap is rejected with an auth error:** check the auth protocol (SHA vs SHA-256 is a common mismatch) and password. Some devices localize keys with a fixed engine ID; that is read from the trap, so it needs no setup here.
- **Names show as numbers:** load the vendor's MIB with **Load MIB**.

## Related tools

[SNMP Walk](snmp-walk.md) · [MIB Browser](mib-browser.md) · [SNMP Sweep](snmp-sweep.md) · [Syslog Server](syslog-server.md) · [Switch Port Mapper](port-mapper.md)
