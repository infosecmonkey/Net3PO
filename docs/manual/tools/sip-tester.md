# SIP Tester

> Check a SIP domain's DNS, ping a SIP server with OPTIONS, test REGISTER with digest auth, and find NAT and SIP ALG rewrites in the path.

**Sidebar group:** Voice · **Works offline:** no (every tab sends DNS or SIP traffic, only when you click) · **Needs admin rights:** no (the reflector needs it only for a port below 1024)

## When to use it

- A phone or trunk will not register and you need to know whether it is DNS, reachability, credentials or an ACL.
- One-way audio or calls that drop after 30 seconds, and you suspect a SIP ALG on a router or firewall.
- Checking a provider's NAPTR and SRV records before pointing a PBX at them.
- Measuring SIP round-trip time and loss to an SBC over UDP, TCP or TLS, and checking its TLS certificate.

## Quick start

1. **DNS chain** tab: enter the SIP domain (the part after the @ in the SIP URI, for example `example.com`) and click **Resolve**.
2. Read the flags, then click **Use this target** on the SRV row you want to test. This fills the target, transport and port for the other tabs.
3. **OPTIONS ping** tab: leave **Count** at 4 and click **Ping**. Each try shows the status, RTT and how many times it was sent.
4. **REGISTER** tab: enter **AOR user**, **Domain / realm** and **Password** (and **Auth username** if it differs), then click **Register**.
5. **ALG / NAT** tab: click **Check** to compare the Via you sent with the one the server echoed.
6. For a full ALG test, start the **Reflector** tab on a machine on the far side of the firewall, then run **ALG / NAT** against that machine's address.

The first time you send to a public address, Net3PO asks you to confirm: providers may rate-limit or block unknown sources that send SIP.

## Inputs and options

Shared target (OPTIONS ping, REGISTER and ALG / NAT tabs):

| Field | What it means | Default / accepted values |
|---|---|---|
| Target / Registrar | Host name, IP address or SIP URI. A `:port` typed here wins over the Port field. IPv6 as `[2001:db8::1]:5060`. | Empty |
| Transport | UDP, TCP or TLS. | UDP |
| Port | Destination port. Follows the transport while it is still the default. | 5060, or 5061 for TLS |
| Ignore certificate errors | TLS only. Continue even when the certificate does not verify; the result still says it failed and that it was ignored. | Off |

DNS chain:

| Field | What it means | Default / accepted values |
|---|---|---|
| SIP domain | Domain to resolve. A SIP URI is accepted; the user part is dropped. | Empty |
| DNS server | Resolver IP, optionally `:port`. | System resolver |

OPTIONS ping:

| Field | What it means | Default / accepted values |
|---|---|---|
| Count | Number of OPTIONS requests. | 4; 1 to 100 |
| Interval (s) | Time between tries. | 1; 1 to 60 |
| Timeout per try (s) | How long to wait for a final response. On UDP the request is retransmitted at 0.5 s, then doubling up to 4 s (RFC 3261 T1 and T2) until this runs out. | 4; 0.5 to 32 |

REGISTER:

| Field | What it means | Default / accepted values |
|---|---|---|
| AOR user | User part of the address of record (From and To). | Empty |
| Domain / realm | Domain of the AOR and the Request-URI (`sip:domain`). | Empty, or filled from the DNS chain |
| Auth username | User name for digest auth, when the provider uses a different one. | Same as AOR user |
| Password | Digest password. Kept in memory only; never logged, saved or shown. | Empty |
| Expires (s) | Registration lifetime requested. | 60; 0 to 86400 |
| Timeout (s) | Wait for each response. | 4 |
| Unregister after success | Send a second REGISTER with `Expires: 0` so the test binding is removed. | On |

ALG / NAT:

| Field | What it means | Default / accepted values |
|---|---|---|
| Timeout (s) | Wait for the response. | 4 |
| Include an SDP body | Send an SDP offer that carries the local address in `o=` and `c=` and an audio port in `m=`, so an ALG has something to rewrite. | On |

Reflector:

| Field | What it means | Default / accepted values |
|---|---|---|
| Bind address | Interface to listen on. | All IPv4 (0.0.0.0) |
| Ports | One or more ports, separated by commas or spaces (16 at most). | 5060 |
| UDP / TCP | Which transports to listen on. | Both |

## Reading the results

**DNS chain.** The NAPTR table lists every record with order, preference, flags, service and replacement. The SRV table shows each name that was queried: the NAPTR replacements first (marked "via NAPTR SIP+D2U" and so on), then `_sip._udp`, `_sip._tcp` and `_sips._tcp` under the domain if NAPTR did not cover them. Each record shows priority, weight, port, target, the target's A and AAAA addresses with their TTLs, the SRV TTL and the lookup time in ms. Flags are grey (info), amber (warning) or red (error), for example:

- target does not resolve (no A or AAAA)
- TTL very low (under 60 s) or very high (over a day)
- all records share one priority with weight 0
- NAPTR points to a name that has no SRV records
- NAPTR flags other than `S`, or no replacement
- target resolves to a private address
- a single target (no DNS failover), non-standard port, no SIPS service
- no SRV at all: clients fall back to the domain's A/AAAA on 5060

Example: `_sip._udp.example.com` priority 10 weight 0 port 5060 target `sip1.example.com` (`192.0.2.10`) and priority 10 weight 0 target `sip2.example.com` (`192.0.2.11`) is flagged "all records share one priority with weight 0".

**OPTIONS ping.** One row per try: status code and reason (green 2xx, blue 3xx, amber 4xx, red 5xx and 6xx, grey for no response), RTT from the first send to the final response, number of sends (more than 1 means UDP retransmits happened) and any provisional responses. The summary shows sent, answered, loss, min/avg/max RTT and jitter (the mean difference between consecutive RTTs). A 404 or 403 to OPTIONS still proves the server is alive and reachable. The Server box lists the `Server` or `User-Agent`, `Allow`, `Supported` and `Accept` headers from the last response. For TLS, the certificate box shows subject, issuer, SANs, expiry and whether the chain verified against the system trust store and covers the host name.

**REGISTER.** The verdict box says whether the registration worked and why not:

| Result | Usual meaning |
|---|---|
| 200 without a challenge | The registrar trusts this source IP, or does not authenticate. |
| 401 or 407 again after credentials | Wrong password, or wrong auth username or realm. |
| 403 after credentials | Credentials rejected, account disabled, or the source IP is blocked by an ACL. |
| 403 without a challenge | Source IP or user agent refused (ACL, geo block, fail2ban). |
| 404 | Unknown user or domain on this registrar. |
| 423 | Expires too short; the Min-Expires value is shown. |
| No response | Registrar down, wrong port or transport, or a firewall dropping SIP. |

The Challenge table shows each WWW-Authenticate or Proxy-Authenticate challenge: realm, algorithm, qop, nonce and stale. When several are offered, SHA-256 is used over MD5. The Digest computation box shows the HA1 input with the password replaced by `<password>`, HA1, the HA2 input (`REGISTER:sip:example.com`), HA2, the response input and the response, so you can compare against the server's debug log. The Exchange table and the raw messages show every request and response.

**ALG / NAT.** The Via check shows the Via that was sent and the one that came back. "Via came back as sent" means no rewrite was seen; a changed host, port, transport or branch means an ALG or a proxy changed it. `received` and `rport` are what the server saw as your source address and port. If they differ from what was sent, NAT is in the path and the public address is shown. If the server set neither, NAT cannot be confirmed either way.

When the target is a Net3PO reflector, the Reflector diff shows the request line by line: `-` lines as this machine sent them, `+` lines as the reflector received them. Changed Via, Contact and SDP `c=`, `m=` and `o=` lines are bold. Example of an ALG at work: `-c=IN IP4 192.168.1.20` and `+c=IN IP4 203.0.113.9`, with the Contact and Content-Length lines also changed. A decremented Max-Forwards or an added Record-Route means a SIP proxy or SBC is in the path, not only a NAT.

**Reflector.** The log lists every request: time, source, local port, transport, method and action (answered, ignored, rate-limited, too-large, bad-message).

## What the results do and do not tell you

- The Via check alone cannot prove there is no ALG: many ALGs rewrite the Via on the way out and restore it on the way back, and they also rewrite Contact and SDP, which a normal server does not echo. Only the reflector diff shows those.
- The reflector echoes the request as a `message/sipfrag` body. An ALG that also rewrites that body on the way back would hide its own changes; this is rare.
- A reflector on the same LAN as the tester sees no ALG. Put it on the far side of the device under test.
- RTT is measured in the app and includes retransmit waits on UDP; compare the Sends column.
- REGISTER answers one challenge (a second one only for a stale nonce). Only qop `auth` or no qop is supported, not `auth-int`. Supported algorithms: MD5, MD5-sess, SHA-256 and SHA-256-sess.
- A successful REGISTER creates a real binding. Calls to that user may ring this machine (and fail) until it unregisters or expires.
- Limits: 100 pings per run, 1 s minimum interval, 32 s maximum timeout, 64 KB per SIP message. The reflector answers 5 requests per second per source (burst 10), drops messages over 16 KB, serves 32 TCP clients at once and closes idle TCP connections after 30 s.

## Online activity and privacy

DNS queries go to the system resolver or the server you enter. SIP requests go only to the target you enter, only when you click. Requests carry `User-Agent: Net3PO SIP Tester` and random Call-ID, tags and branches. The reflector listens only while running and answers only OPTIONS and INVITE; it never forwards anything and sets up no media.

The password is kept in memory while the app runs; it is never written to disk, logged or included in results. With "Keep results between sessions" on, the target, the DNS result, the last ping and the last ALG check are saved; REGISTER results are not (a digest response with its nonce could be used to guess the password offline).

## Export and projects

No export from this tool yet. Copy raw messages from the expanded sections.

## Platform notes

- No admin rights are needed to send. The reflector needs admin or root only for ports below 1024; 5060 normally works, but a softphone or PBX on the same machine may already hold it (use 5080).
- When the target answers UDP with ICMP port unreachable, the try fails at once with "nothing listening on that UDP port" instead of timing out. If a firewall drops the ICMP, it times out instead.
- TLS uses the operating system trust store, so enterprise CAs installed on the machine are honored. If it is empty, the bundled Mozilla roots are used and the result says so.

## Troubleshooting

**"no response within N ms" on every try.** The server is down, the port or transport is wrong, or a firewall drops SIP. Try TCP, check the DNS chain for the right port, or confirm with a packet capture.

**"ICMP port unreachable".** Nothing listens on that UDP port at that address. Check the port and the DNS chain.

**"certificate verification failed".** The certificate box shows why (unknown issuer, expired, name mismatch). Fix the server, or turn on **Ignore certificate errors** to test the rest anyway.

**"challenged; enter a password to answer it".** The registrar wants credentials. Enter the password and run again.

**"the challenge has no Digest scheme with a supported algorithm".** The server offered only an algorithm this tool does not support (for example SHA-512-256).

**"cannot bind UDP ...: already in use".** Another SIP application holds that port. Pick a different port, such as 5080.

## Related tools

[Dig](dig.md) · [DNS Analyzer](dns-analyzer.md) · [TLS Inspector](tls-inspector.md) · [Port Scanner](port-scanner.md) · [PCAP Inspector](pcap-inspector.md)
