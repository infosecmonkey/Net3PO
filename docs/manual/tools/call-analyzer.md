# Call Analyzer

> Triage SIP calls from a PCAP or PCAPNG capture: calls list, ladder diagram, problem flags, SDP offer and answer, and RTP loss, jitter and an estimated MOS.

**Sidebar group:** Voice · **Works offline:** yes · **Needs admin rights:** no (it reads capture files; it does not capture)

## When to use it

- A user reports dropped calls at about 32 seconds, one-way audio or "call failed" and you have a capture from the phone, the PBX, the SBC or the firewall.
- You need to see who sent what in a call (INVITE, 18x, 200 OK, ACK, BYE) without building a Wireshark VoIP flow by hand.
- You want to check the SDP: is there a common codec, do ptime and DTMF match, did someone put the call on hold, is the media address private.
- You want quick RTP numbers per direction (loss, jitter, gaps) and a rough voice quality estimate for a ticket.

## Quick start

1. Open **Call Analyzer** from the Voice group, or click **Open in Call Analyzer** in the [PCAP Inspector](pcap-inspector.md) when it finds SIP.
2. Click **Open capture...** and choose a `.pcap`, `.pcapng`, `.cap` or `.dmp` file. **Stop** ends the read early.
3. Read the summary cards, then pick a call in the calls list. The first call opens by itself.
4. On **Ladder**, follow the messages; click an arrow to see the full SIP message.
5. Check **Flags** for the problems found, **SDP** for the offer and answer side by side, and **RTP** for stream health.
6. Use **Save WAV...** on a G.711 stream to listen to one direction.
7. Use **Export** to save a report or add it to a project.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Open capture... | Loads and analyzes a capture file in one pass. | PCAP or PCAPNG of any size (streamed). |
| Stop | Cancels reading. Results then cover only the part read. | Shown while loading. |
| Filter box | Case-insensitive match on Call-ID, From, To, status and type. | Free text. |
| Show REGISTER, OPTIONS and other dialogs | Lists Call-IDs without an INVITE (registrations, OPTIONS pings, SUBSCRIBE, MESSAGE). | Off, unless the capture has no calls. |
| Offer and answer (SDP tab) | Picks the offer/answer exchange to compare when a call has re-INVITEs or UPDATEs. | The first one. |
| Save WAV... (RTP tab) | Saves one G.711 stream as 16-bit 8 kHz WAV. | G.711 streams only. |

## Reading the results

**Summary cards.** Calls (Call-IDs with an INVITE), SIP messages, RTP streams, malformed SIP, and **SIP over TLS, not decodable** (packets on TCP 5061, which are encrypted). **TCP gaps in SIP** appears when a SIP-over-TCP stream misses bytes.

**Calls list.** Start time (UTC), From and To (user part of the URI, for example `+15555550100`), status, duration (answer to BYE), messages, streams, the lowest estimated MOS of the call's streams, and counts of problems and warnings. Status comes from the final response to the initial INVITE:

| Status | Meaning |
|---|---|
| Answered | 2xx to the INVITE. |
| Busy | 486 Busy Here or 600 Busy Everywhere. |
| Cancelled | 487 Request Terminated, or a CANCEL with no final response. |
| Failed | Any other 3xx to 6xx, with the code. After a 401/407 challenge the INVITE sent with credentials counts. |
| Ringing | 18x but no final response in the capture. |
| No answer | No 18x and no final response. |

**Call header.** Caller and callee (the INVITE's source and destination), ringing after (INVITE to first 18x), answered after (INVITE to 2xx), duration, and which side sent the BYE.

**Ladder.** One column per IP:port, in order of appearance (up to 16; more endpoints share the last column). The left gutter shows seconds since the first message and the delta from the previous one. Requests are drawn in the text colour, 1xx muted, 2xx green, 3xx in the accent colour and 4xx to 6xx red. `(SDP)` marks a message with a body; dashed arrows are retransmissions. Click an arrow (or focus it and press Enter) to see the message text, its transport, packet number and time.

**Flags.** Problems first, then warnings and notes:

| Flag | What it means |
|---|---|
| retransmitted SIP messages | The same request or response (same CSeq, Via branch, To tag and hop) seen again: lost packets or a peer not answering. Over 3 is a warning. |
| 200 OK to INVITE was never acknowledged | No ACK with the same CSeq number after the 200 OK. |
| BYE about 32 s after the 200 OK with no ACK | The classic drop: the UAS retransmits the 200 OK for 64 x T1 (32 s), then gives up and hangs up. The ACK is not reaching it: check NAT, the SIP ALG, and the Contact and Record-Route of the 200 OK. |
| 488 / 415 / 606 ... codec or SDP not accepted | The far end rejected the offer. Compare the SDP. |
| other 4xx to 6xx | The code, reason and sender, plus the `Reason` or `Warning` header when present. A 401/407 is a note (normal authentication challenge); a 487 after CANCEL is not flagged. |
| Via sent-by / Contact is private but the packet came from public ... | The device behind NAT put its private address in SIP. Likely missing `rport`/STUN, or a SIP ALG rewriting badly. |
| SDP c= is private but the message came from public ... | Media will be sent to an unreachable address: expect one-way or no audio. If the address is simply different (media server, SBC), it is a note. |
| SDP: no common voice codec | Offer and answer share no codec (DTMF events and comfort noise are ignored). |
| One-way audio | An answered call with RTP in one direction only. Far fewer packets in one direction (under one fifth) is a warning. No RTP at all is a note: the capture point may not see the media path. |
| RTP loss, jitter, gaps | 5% loss or more and jitter of 30 ms or more are warnings; a gap of 200 ms or more between packets is a note (silence suppression, hold, or loss). |

**SDP.** The offer and the answer side by side, per m-line: address and port, protocol, codecs (`PT name/rate` with fmtp), ptime, direction and DTMF. For a late offer (INVITE without SDP), the offer is in the 200 OK and the answer in the ACK. A codec on one side only, a ptime difference, a direction other than sendrecv, and DTMF on one side only are highlighted. The list below the table explains each mismatch:

- no common voice codec;
- ptime differs;
- telephone-event on one side only, or on neither side: DTMF then has to use SIP INFO or in-band tones;
- hold or inactive (sendonly, recvonly, inactive or `c=0.0.0.0`);
- SRTP on one side only;
- a stream rejected with port 0.

**RTP.** One row per stream (source, destination, SSRC). Streams are tied to the call by the addresses in its SDP; a row marked "by port" matched only the port, which usually means NAT rewrote the address. Each row shows the codec and payload type (other payload types such as telephone-event are listed apart), packets received of expected, lost (and percent), out of order, duplicates, max and mean jitter, max delta (largest gap between packets), estimated MOS, and RTCP if present: the last reported fraction lost (with the maximum), cumulative lost, reported jitter, and how many reports came from which address.

Example: an answered call between `192.0.2.10` and `198.51.100.20` shows two PCMU streams, `192.0.2.10:40000 > 198.51.100.20:50000` with 98 of 100 packets (2 lost, 2.0%), max delta 60 ms, estimated MOS 4.22, and the reverse with no loss and estimated MOS 4.40.

**Estimated MOS.** Hover the value for the inputs. It is a simplified ITU-T G.107 E-model: R = 93.2 - Id - Ie-eff, then the standard R to MOS mapping.

- Ie and Bpl per codec from G.113: G.711 0 and 25.1 (with packet loss concealment), G.729 11 and 19; G.722 uses the G.711 values; Opus, iLBC and GSM use approximate values. Codecs not in the table use G.711 values and show an asterisk.
- Loss is treated as random (BurstR 1), so bursty loss sounds worse than the estimate.
- Id uses a delay proxy: packetization (ptime) plus codec delay plus a jitter buffer of twice the mean jitter. Real one-way network delay cannot be measured from one capture point and is not included.

Use it to compare streams and calls, not as a measured score. 4.0 and above is good, 3.6 to 4.0 fair, below 3.6 poor.

**Other streams.** RTP streams with at least 20 packets that no call's SDP explains are listed under **RTP streams not tied to any call**.

## What the results do and do not tell you

- SIP is found on UDP and TCP port 5060 and on any port when the payload starts with a SIP request or status line. SIP over TCP is reassembled per connection and framed by Content-Length; IPv4-fragmented SIP over UDP is reassembled. IPv6 fragments are not.
- SIP over TLS (5061) is encrypted and is only counted. SRTP media headers are readable, so loss and jitter still work; audio cannot be decoded.
- Compact header names (`i:`, `v:`, `f:`, `t:`, `m:`, `l:`, `c:` and others) and folded header lines are understood.
- Facts come from the capture point. A missing ACK or a one-way stream may be outside what the capture point sees (for example the capture is on one side of an SBC).
- Jitter is the RFC 3550 interarrival jitter at the codec clock rate (from the SDP or the static payload type; for unknown dynamic types it is inferred from the timestamps).
- Limits: messages over 64 KB or with more than 128 headers are counted as malformed; 5,000 Call-IDs, 1,000 messages per call, 128 MB of kept message text, 10,000 SIP TCP connections and 20,000 RTP streams. A warning says when a limit was reached. The three most recently opened captures stay in memory.

## Online activity and privacy

Nothing goes online. Captures are read locally. **Save WAV...** writes only the file you choose. Nothing else is saved unless you export or add to a project.

## Export and projects

The **Export** menu offers HTML, PDF, Markdown, Plain text, **Redacted...** and **Add to project**. See [Export and redaction](../export-and-redaction.md) and [Projects and notes](../projects-and-notes.md).

The report contains the capture summary, the calls list (up to 500), and for the selected call: the summary, flags, the ladder as text (time, delta, hop, message, CSeq, SDP and retransmission marks), the SDP comparison and the RTP statistics. It does not include full SIP message text. Phone numbers and addresses are included, so consider **Redacted...** before sharing.

## Platform notes

The same on macOS, Windows and Linux.

## Troubleshooting

**"not a PCAP or PCAPNG file".** The file is not a capture. For FortiGate sniffer text, convert it first with [FortiGate Sniffer to PCAP](forti-sniffer.md).

**No calls listed, but SIP is in the capture.** The SIP may be on TLS (5061), or the Call-ID header is missing. Check **malformed SIP** and **SIP over TLS, not decodable**.

**No RTP tied to the call.** The capture point does not see the media, or the media goes to addresses the SDP does not name. Check **RTP streams not tied to any call**.

**"only G.711 (PCMU or PCMA) streams can be saved as audio".** Other codecs are not decoded. Use Wireshark's RTP player.

**"this capture is no longer loaded; open it again".** Only the three most recent captures stay in memory.

## Related tools

[PCAP Inspector](pcap-inspector.md) · [FortiGate Sniffer to PCAP](forti-sniffer.md) · [Packet Filter Builder](filter-builder.md)
