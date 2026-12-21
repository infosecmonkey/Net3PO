# Client Health Report

> One run checks this computer's address, gateway, DNS, Wi-Fi, proxy, reachability and clock, grades each result pass, warn or fail, and exports a report for a ticket.

**Sidebar group:** Troubleshooting · **Works offline:** partly (the local checks need no internet; DNS, targets, the clock and the internet checks send traffic) · **Needs admin rights:** no

## When to use it

- A user reports "the internet is down" or "it's slow". Run it on their computer and attach the report to the ticket.
- Before escalating: show the next tier which layer failed (no address, no gateway, DNS, a proxy, one application).
- After a fix: run it again and attach the clean result.
- At a new site or on a new laptop image: confirm DHCP, DNS, Wi-Fi and the proxy are what you expect.

## Quick start

1. Check the **Targets** list: add the applications the user cannot reach (for example `https://intranet.example.com` or `fileserver.example.com:445`).
2. Optionally type an **Internal name to resolve** (a name only your DNS answers).
3. Click **Run checks**. A run takes 5 to 20 seconds; **Stop** ends it after the current step.
4. Read the tiles (fail, warn, pass), then the rows. Untick **Show passing and info rows** to see only problems.
5. Type the **Ticket**, **Location** and **Notes**, then **Copy summary** for the ticket text, or **Export** for a PDF, HTML, Markdown or text report.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Targets | One per line. A URL gets an HTTP request (status and time); `host:port` a TCP connect; a bare host a TCP connect to 443. | Two public HTTPS sites; up to 20 |
| Internal name to resolve | Looked up through the system resolver. Catches split DNS and VPN DNS problems. | Empty (skipped) |
| Public name to resolve | Looked up through the system resolver and sent to each configured DNS server directly. | `example.com` when empty |
| NTP server | Measures this computer's clock offset. | `pool.ntp.org`; empty skips the check |
| Read the Wi-Fi link | SSID, BSSID, band, channel, width, signal, noise, SNR, link rate and security of the current connection. | On |
| Public IP, ISP and captive portal | Asks outside services; see Online activity. | Off |
| Quick speed test | 5 s each way to Cloudflare with 4 streams, up to 250 MB. Adds a Speed test line with download, upload, latency and the bufferbloat grade (a warning at C or worse). See [Speed Test](speed-test.md). | Off |
| Ticket, Location, Notes | Added to the summary and the report. | Empty |

Settings other than the ticket fields are saved for next time.

## Reading the results

Rows are grouped by section. **PASS** and **FAIL** are graded against the thresholds below; **INFO** is a fact with no grade; **SKIPPED** means it could not be read, with the reason.

| Section | Check | Warn | Fail |
|---|---|---|---|
| Computer | Uptime | over 30 days | |
| Network | IP address | | no usable address, or a 169.254.x.x self-assigned address (DHCP did not answer) |
| Gateway | Default gateway | | no IPv4 default route |
| Gateway | Gateway ping (best of 3) | over 20 ms, or no reply but the gateway is in the ARP table | over 100 ms, or no reply and no ARP entry |
| DNS | Each lookup | over 200 ms | no answer, an error code, or no addresses |
| Wi-Fi | Signal | under -67 dBm | under -75 dBm |
| Wi-Fi | SNR | under 25 dB | under 15 dB |
| Wi-Fi | Link rate | under 24 Mbps | |
| Wi-Fi | Security | open or WEP | |
| Reachability | Each target | over 500 ms | refused, timeout, DNS failure or TLS error |
| Clock | Offset | 2 s or more | 5 minutes or more (Kerberos and TLS break) |
| Internet | Captive portal | | anything other than the expected page |

Other rows are information: interfaces and their addresses, VPN tunnel interfaces that are up, extra default routes, DNS servers, proxy settings (HTTP, HTTPS, SOCKS, PAC, auto-detect, environment variables and, on Windows, the WinHTTP proxy used by services), and the public IP with the ISP's AS name.

**Copy summary** puts a short text on the clipboard: computer and OS, ticket and location, the counts, every FAIL and WARN row (fails first), the gateway with its ping time and the Wi-Fi network. Paste it into the ticket.

## What the results do and do not tell you

- A gateway that does not answer ping is not necessarily down: many firewalls drop ping to themselves. The ARP entry shows it is alive on the segment.
- DNS is tested against each configured server directly and through the system resolver. A failure on one server with a pass on another points at that server; a failure through the system resolver only points at the OS resolver, a VPN client or a security agent.
- Reachability checks a TCP connect or one HTTP request. A pass shows the path and the service answer; it does not prove the application works after login.
- Proxy rows show what is configured, not whether the proxy works. When a PAC file is set, targets are still tested directly; a target that fails directly but works in the browser points at the proxy path.
- The Wi-Fi row is the link at that moment. For roaming, coverage or channel problems use the Wi-Fi Analyzer or Site Survey.

## Online activity and privacy

Local checks run the OS's own commands (the same ones as [Network Snapshot](net-snapshot.md)) plus `scutil --proxy` on macOS, `reg query` and `netsh winhttp show proxy` on Windows, and `gsettings` on Linux. Proxy passwords in URLs or environment variables are replaced with `***` before they reach the screen.

Traffic sent: ICMP echo to the default gateway, DNS queries to each configured server, connections to your targets, and NTP to the server you set. With **Public IP, ISP and captive portal** ticked, it also asks `https://1.1.1.1/cdn-cgi/trace` (Cloudflare) for the public IP, RIPEstat for the ISP name, and `http://captive.apple.com/hotspot-detect.html` for a captive portal. With **Quick speed test** ticked, it downloads from and uploads to `speed.cloudflare.com` for about 10 s, up to 250 MB. Nothing else is sent, and nothing is stored except the settings.

The report contains the host name, addresses, MAC addresses, SSID and public IP. Use **Export > Redacted** before sharing it outside your team. See [Export and redaction](../export-and-redaction.md).

## Platform notes

- **macOS:** without Location Services access, macOS hides the Wi-Fi network name and BSSID; the panel offers **Allow location**. Signal, noise and channel still work.
- **Windows:** the per-user proxy comes from the Internet Settings registry key; the WinHTTP proxy is listed separately because services and some agents use it instead.
- **Linux:** proxy settings are read from GNOME (`gsettings`) and the environment. Wi-Fi needs NetworkManager.
- Gateway ping uses an unprivileged ICMP socket where the OS allows it. Where it cannot, the row shows why, and the ARP check still applies.

## Troubleshooting

**"A health check is already running."** Wait for the current run or click **Stop**.

**Wi-Fi shows "Not connected to Wi-Fi."** The computer is wired, or Wi-Fi is off. Untick **Read the Wi-Fi link** to leave the row out.

**Every target fails but DNS and the gateway pass.** Look at the Proxy section: the network may only allow traffic through a proxy.

**Captive portal fails.** Open a browser and complete the hotel, guest or airport login page, then run again.

## Related tools

- [Network Snapshot](net-snapshot.md) to record and compare the full configuration before and after a fix.
- [Connectivity Monitor](conn-monitor.md) to watch targets over time for drops.
- [DNS Benchmark](dns-benchmark.md) to compare resolvers.
- [Wi-Fi Analyzer](wifi-analyzer.md) for the radio environment.
- [Throughput Tester](iperf.md) for speed against your own iPerf server.
