# Traffic Generator

> Generate test traffic toward or through a firewall (TCP, UDP, DNS, HTTP, ICMP and the EICAR test file), or replay the client side of flows from a capture as real sessions. Normal sockets only, no admin rights.

**Sidebar group:** Troubleshooting · **Works offline:** no (sends traffic only when you click **Start** or **Replay**) · **Needs admin rights:** no

Only send traffic to equipment you own or are authorized to test.

## When to use it

- You built a policy and want to see hit counts, sessions and logs move without waiting for users.
- You are checking that a web filter, application control, DNS filter or AV profile blocks what it should: HTTP 403 block pages, NXDOMAIN or sinkholed DNS answers, a reset EICAR download.
- A customer sent a capture of a problem flow and you want to push the same requests through your lab FortiGate.
- You need steady background traffic while you run `diagnose sniffer packet` or `diagnose debug flow`.

## Quick start

**Generate**

1. Open **Traffic Generator** from the Troubleshooting group. The **Generate** tab is selected.
2. Tick the traffic types. TCP, UDP, DNS, HTTP and ICMP are on; EICAR is off.
3. Enter a **Target** for TCP, UDP and ICMP: a host behind the firewall, or a firewall interface.
4. Leave the ports, DNS server, domains and URLs empty to use the built-in lists, or enter your own.
5. Set **Duration**, **Rate** and **Workers**, then click **Start**. Click **Stop** to end early.

**Replay PCAP**

1. Switch to **Replay PCAP** and click **Open capture...** (PCAP or PCAPNG).
2. Tick the flows to replay. **Filter flows** narrows the list by address, port, protocol or service.
3. Leave **Send to IP** empty to send each flow to its captured server, which routes it through the firewall the same way, or enter a lab server's IP. **Port** works the same way.
4. Click **Replay N flows**.

## Inputs and options

**Generate tab**

| Field | What it means | Default / accepted values |
|---|---|---|
| Types | TCP connects to a random port from the list and sends one line. UDP sends 32 to 512 random bytes to a random port. DNS sends an A query for a random domain. HTTP fetches a random URL. ICMP sends one echo request (IPv4). EICAR downloads the EICAR anti-malware test file from secure.eicar.org. | TCP, UDP, DNS, HTTP, ICMP |
| Target | Destination for TCP, UDP and ICMP. | Host name, IPv4 or IPv6 (ICMP is IPv4 only). |
| DNS server | Resolver the DNS queries go to. | 8.8.8.8 |
| TCP ports | Comma or space separated, ranges allowed (`8000-8010`). | 21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5900, 8080, 8443. Up to 1,000. |
| UDP ports | As above. | 53, 69, 123, 161, 500, 514, 1900, 4500, 5060 |
| Domains (DNS) | One per line; `#` starts a comment. | 12 common sites when empty. |
| URLs (HTTP) | One per line, `http://` or `https://`. | 10 common sites when empty. |
| Duration (s) | How long to run. 0 runs until **Stop**. | 60. At most 86,400 (24 hours). |
| Rate (/s) | Total events per second across all workers. Each worker waits a random 0.5 to 1.5 times its interval, so traffic is not perfectly periodic. | 5. 0.1 to 100. |
| Workers | Events in flight at once. | 4. 1 to 16. |
| Timeout (s) | Per event: connect, DNS reply, HTTP response, ICMP reply. | 3. 1 to 30. |
| Skip TLS verification | Accept any certificate on HTTPS and EICAR, for SSL deep inspection with a CA this computer does not trust. | Off |

**Replay PCAP tab**

| Field | What it means | Default / accepted values |
|---|---|---|
| Open capture... | Reads the capture and lists every TCP connection and UDP conversation in which the client sent data. | PCAP, PCAPNG. Up to 5,000 flows and 64 MB of payload kept. |
| Send to IP | Send every selected flow here instead of its captured server. | Empty (captured server). IP address only. |
| Port | Use this port instead of the captured one. | Empty (captured port). |
| Timing | **Captured gaps** waits between chunks as the capture did; **As fast as possible** does not wait. | Captured gaps |
| Speed (x) | Divides the captured gaps (2 is twice as fast). | 1. 0.1 to 100. |
| Max gap (ms) | Longest pause between chunks, so a long idle period in the capture does not stall the replay. 0 keeps the captured gaps. | 2000 |
| Loops | Replay the selection this many times. | 1. 1 to 100. |
| Parallel | Flows replayed at once. | 4. 1 to 16. |
| Timeout (s) | Connect, send and reply wait. | 5. 1 to 30. |
| Wait for the server where the capture had a reply | Before sending the next client chunk, read the server's answer (up to the size captured, or until the timeout). Off: send the client side without waiting. | On |

**Clear all** (on both tabs) puts both forms back to their defaults and removes the log, the totals, the loaded capture's flow list and the replay results. It is disabled while a run or replay is active; stop it first.

## Reading the results

**Generate.** A table counts OK and Failed per type, and the log lists the newest 300 events: time, type, target, result and time taken.

- TCP: "connected", or the socket error ("connection refused" means a reset came back; a timeout usually means a silent drop).
- UDP: "sent N bytes". UDP has no answer, so a send counts as OK even if the firewall drops it; check the firewall's logs.
- DNS: the response code. NOERROR counts as OK; NXDOMAIN, REFUSED or no reply count as failed. A DNS filter block shows up as one of those, or as an answer pointing at the block portal.
- HTTP and EICAR: "HTTP 200" is OK. A 4xx or 5xx is shown as "possible block page". A reset or TLS error often means the AV or SSL inspection profile stopped it.
- ICMP: "echo reply", "no reply", "unreachable code N" or "TTL exceeded".

**Replay.** One row per replayed flow: the flow, where it was sent, OK or Failed with the reason, bytes sent and received, and time taken. The line above the table totals the run. The flow list notes **no handshake in capture** (the capture started mid-connection, so client and server were guessed from who sent first) and **incomplete** (bytes were missing from the capture, or a cap was reached).

## What the results do and do not tell you

- Replay recreates sessions, not packets. TCP payloads go over a new connection with this computer's address, ports, sequence numbers and options; UDP payloads go from a new socket. A stateful firewall would drop captured TCP packets re-injected mid-stream, so this is what passes a policy. Captured TTLs, flags, fragments and checksums are not reproduced, and payloads are not rewritten (an HTTP `Host` header still names the captured site).
- The real server answers for itself. Replay counts the bytes it returns but does not compare them with the capture.
- Generated traffic comes from this computer. To test a policy for another subnet, run Net3PO on a machine in that subnet.
- UDP sends always succeed locally; only the firewall's logs show whether they passed.
- ICMP uses the same unprivileged method as Visual Traceroute; where the OS blocks it (some Linux setups), ICMP events fail with "cannot send ICMP".

## Online activity and privacy

**Start** sends only the selected traffic types to the target, the DNS server and the URLs you configured (or the built-in lists), until the duration ends or you click **Stop**. EICAR contacts secure.eicar.org. **Replay** sends only the selected flows' client payloads to their captured servers or the IP you entered. Nothing is sent without a click, and nothing is stored: settings, logs and the loaded capture stay in memory until you quit, open another capture or click **Clear all**. With **Keep results between sessions** on in [Settings](settings.md#results), both forms, the totals and the newest 1,000 log events are saved and come back at the next launch; a loaded capture is not, so open it again to replay.

## Export and projects

Both tabs have an **Export** menu: HTML, PDF, Markdown, Plain text, **Redacted...** and **Add to project**. The generate report has the run settings, the per-type table and up to 1,000 recent events. The replay report has the capture, target, timing and totals, and one row per replayed flow. See [Export and redaction](../export-and-redaction.md).

## Platform notes

Everything uses normal TCP and UDP sockets on macOS, Windows and Linux. ICMP follows [Visual Traceroute](traceroute.md#platform-notes).

## Troubleshooting

**"enter a target host or IP address for TCP, UDP or ICMP".** One of those types is ticked and Target is empty.

**"rate must be between 0.1 and 100 events per second".** Lower the rate.

**Every TCP event times out.** The firewall or target drops the traffic silently, or the target is not reachable from here. Check routing and the policy.

**Every HTTP event fails with a certificate error.** The firewall is doing deep inspection with a CA this computer does not trust. Install the CA, or tick **Skip TLS verification**.

**"not a PCAP or PCAPNG file".** Open a capture saved by Wireshark, tcpdump, FortiGate or the FortiGate Sniffer to PCAP tool.

**"connect: Connection refused" or a timeout on replay.** Nothing listens on that address and port, or the firewall blocked it. Check the firewall's logs, or send to a lab server with **Send to IP**.

## Related tools

- [PCAP Inspector](pcap-inspector.md) to look inside a capture before replaying it.
- [FortiGate Sniffer to PCAP](forti-sniffer.md) to turn `diagnose sniffer packet` output into a capture.
- [Debug Flow Parser](debug-flow.md) to read what the FortiGate did with the generated sessions.
- [Port Scanner](port-scanner.md) and [HTTP Troubleshooter](http-troubleshooter.md) for single checks.
