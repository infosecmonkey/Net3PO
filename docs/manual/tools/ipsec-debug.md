# IPsec Debug Analyzer

> Paste FortiGate IKE debug output from one end of a tunnel, or from both, and get the failure with the lines it rests on.

**Sidebar group:** Fortinet · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- A site-to-site or dial-up IPsec tunnel will not come up and the IKE debug is hundreds of lines long.
- You manage both FortiGates and want to know which side rejects the tunnel, or which way the packets are lost.
- You need a clear cause and fix for a ticket.

SSL VPN is not covered: it is deprecated. Move SSL VPN users to IPsec dial-up.

## Quick start

1. Click **How to collect**, type the peer's address and copy the commands. Run them on the FortiGate, bring the tunnel up (or wait for the peer to try), then turn the debug off.
2. Paste the output, or **Open file...** for a saved session log.
3. If you manage the other end too, tick **I have the debug from both ends** and paste its debug, captured during the same attempt.
4. Click **Analyze**. Read the headline, then the findings. Click a line number to see it in the tunnel's timeline.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Debug (side A) | Output of `diagnose debug application ike -1`. Console timestamps and CLI prompts are ignored. | Up to 20 MB |
| I have the debug from both ends | Shows a second box for the other FortiGate's debug. | Off |
| Side names | Labels for the two debugs in findings and reports. | Head end, Remote site |
| Peer address | Fills the log filter in the collection commands. | |

Collection commands (7.0 and later):

```
diagnose debug reset
diagnose vpn ike log filter clear
diagnose vpn ike log filter rem-addr4 <peer-ip>
diagnose debug console timestamp enable
diagnose debug application ike -1
diagnose debug enable
diagnose debug disable
diagnose debug reset
```

On FortiOS 6.4 and earlier the filter is `diagnose vpn ike log-filter dst-addr4 <peer-ip>`.

## Reading the results

The **headline** names each tunnel and its outcome. With both sides, it names the cross-side problem when there is one.

**Findings** are ranked: errors first. Each has what happened, a fix and, where it applies, a FortiOS CLI starting point. Check any CLI against your configuration before applying it.

| Finding | What it means |
|---|---|
| No proposal chosen (phase 1 or 2) | No encryption, integrity, PRF and DH group combination in common. The proposal table shows which settings differ. |
| Pre-shared key mismatch | The peer's authentication does not verify with this key. |
| Peer authentication failed | Authentication failed for another reason: certificates or the local ID / peer ID. |
| No phase 1 matches this peer | The responder found no phase 1 for the request: address, interface, IKE version, mode or IDs differ. |
| Phase 2 selectors do not match | The local and remote subnets do not mirror each other. |
| No firewall policy uses this tunnel | FortiOS will not set up the IPsec SA until a policy references the tunnel interface. |
| IKE version mismatch | One side runs IKEv1, the other IKEv2. |
| Certificate authentication failed | The peer certificate did not validate. |
| User authentication failed (XAUTH / EAP) | A dial-up user's credentials were rejected. |
| The peer never answered | This side kept sending and nothing came back. Inferred from the packet lines, not stated by FortiOS. |
| DH group mismatch on the first offer, DPD, fragmentation, negotiation timed out | Warnings that often accompany the cause. |

With both sides:

| Finding | What it means |
|---|---|
| Side A's IKE packets never reached Side B | A sent an exchange that never appears in B's debug, although B's debug logged other IKE traffic. Something in the path drops UDP 500 or 4500. |
| Side B's replies never reached Side A | B received the exchange and answered; A never received the answer. |
| The two sides' proposals differ | Each side's configured proposal compared with the other's. |
| The two debugs share no IKE exchange | The captures were not taken during the same attempt; the path checks are skipped. |

When the other side's debug shows the packets arriving, "The peer never answered" becomes an information note that points at the other side's reason.

The **proposal tables** compare this side's configured proposal with what the peer offered (one side), or side A's with side B's (both sides). Rows marked mismatch have no value in common. Lifetimes may differ; FortiOS uses the lower one.

The **tunnel** list shows each phase 1 name with IKE version, mode, role, addresses, NAT detection, packets sent and received, and the outcome. Open one to see its selectors and timeline; **Notable lines only** hides routine lines.

Worked example: the branch shows "to-hq: failed: no proposal chosen (phase 1)". The proposal table shows the branch offering AES128, SHA1 and DH group 2 while the hub is configured for AES256, SHA256 and group 14. Set the branch's proposal and DH group to match.

## What the results do and do not tell you

- A cause is reported only when FortiOS logs it. "The peer never answered" and the path findings are inferences and say what they are based on.
- One side's debug shows one point of view. Silence from the peer can be a path problem or a peer with no matching phase 1; the other side's debug tells them apart.
- The two debugs are matched by IKE SPI, not by time, so clock differences do not matter. They must cover the same attempt.
- The messages matched are those FortiOS 7.x writes; wording differs between versions. If a failure is not recognized, the timeline still shows every line.

## Online activity and privacy

None. The debug contains public addresses, peer IDs and usernames: **Redact for a ticket...** sends the text to the [Obfuscator](obfuscator.md) before you share it.

## Export and projects

**Export** writes the headline, findings, proposal tables and tunnel summary as PDF, HTML, Markdown or text, and can add it to a project. See [Export and redaction](../export-and-redaction.md).

## Troubleshooting

**"No IKE debug lines found".** The paste has no lines starting with `ike`. Check that `diagnose debug application ike -1` and `diagnose debug enable` were both run, and that the log filter matched the peer.

**Only one tunnel shows up from many.** The log filter limited the debug to one peer. Clear it with `diagnose vpn ike log filter clear` to see all tunnels.

**"This is SSL VPN output".** SSL VPN is not supported; it is deprecated.

## Related tools

- [Debug Flow Parser](debug-flow.md) once the tunnel is up but traffic does not pass.
- [FortiGate Sniffer to PCAP](forti-sniffer.md) to capture UDP 500/4500 and ESP on the WAN.
- [Fortinet Command Builder](forti-builder.md) for other diagnose commands.
