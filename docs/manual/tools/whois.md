# WHOIS / RDAP

> Find out who holds a domain, IP address, prefix or AS number, with the abuse contact, and optionally check how the address is routed: origin AS, RPKI, visibility and AS paths.

**Sidebar group:** Troubleshooting · **Works offline:** no (every lookup asks a registry, and the routing check asks RIPEstat) · **Needs admin rights:** no

## When to use it

- During an incident: who owns the IP that is scanning you, and where to send the abuse report.
- Check a domain's registrar, creation and expiry dates, status locks and name servers, for example when a domain stops resolving or looks freshly registered.
- Confirm that a prefix is announced by the AS you expect, that RPKI says it is valid, and that most of the internet sees it (after a change, or when you suspect a hijack or a leak).
- Look up an AS number: who holds it, whether it is announced, and its main upstreams.

## Quick start

1. Open **WHOIS / RDAP** from the Troubleshooting group.
2. Type a domain (`example.com`), an IP (`192.0.2.10`), a prefix (`192.0.2.0/24`) or an AS number (`AS64500` or `64500`). URLs, email addresses and defanged values (`example[.]com`) work too; the tool uses the host or domain.
3. Leave **Routing check** on to include RPKI, visibility and AS paths for IPs, prefixes and ASNs.
4. Click **Look up** or press **Enter**.
5. Read the registration card, then **Contacts** (abuse contacts come first), then **Routing**.
6. Click an AS number, a CIDR or an upstream chip in the result to look that up next.
7. Use **Export** to save the result or add it to a project.

You can also select an IP, prefix, domain or AS number in another tool, right-click it and choose **Send To > WHOIS / RDAP**.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Query | Domain, IPv4 or IPv6 address, prefix (CIDR) or AS number. A prefix is normalized to its network address (`192.0.2.77/24` becomes `192.0.2.0/24`). Internationalized domains are converted to their `xn--` form. | Empty. Up to 300 characters. |
| Routing check | Also ask RIPEstat for routing data. Applies to IPs, prefixes and AS numbers; domains only get registration data. | On. Remembered between sessions. |

Private, reserved and documentation addresses (RFC 1918, loopback, 192.0.2.0/24 and similar) and private AS numbers (64512 to 65534, 4200000000 and up) are refused with a message, since no registry holds them.

## Reading the results

- **Domain registration:** registrar and IANA registrar ID, registered, expiry (with a badge when it expires within 30 days or has expired), last changed, status codes such as `client transfer prohibited`, name servers and whether the delegation is DNSSEC signed. For thin registries such as .com and .net, the tool also reads the registrar's own RDAP record and fills in what the registry left out.
- **AS registration:** the AS range, holder, country and the registry's remarks.
- **Network registration** (IPs and prefixes): network name, owner, range and CIDRs, country, allocation type and dates.
- **Contacts:** abuse contacts first (highlighted), then the others, with email and phone. Registries often redact personal data; redacted registrants are not shown as the holder.
- **WHOIS:** for TLDs with no RDAP service, the text from the registry's WHOIS server, found through `whois.iana.org`.
- **Routing (RIPEstat):**
  - **Announced prefix** and **Origin AS**: the most specific route in the global table that covers the query. More than one origin is flagged; that can be legitimate (anycast) or a hijack.
  - **RPKI**: route origin validation per origin AS. **Valid** means a ROA authorizes this AS and prefix length. **Invalid: origin AS not authorized** and **Invalid: more specific than the ROA allows** mean networks that filter on RPKI drop the route. **Not found** means no ROA covers it.
  - **Visibility:** how many RIPE RIS peers see the route. Close to all is normal for a global route; a low share points at filtering, a recent change or a leak.
  - **First seen**, **More specifics**, and for an AS, **Neighbours** (upstream and downstream counts).
  - **Adjacent ASNs in paths:** the AS just before the origin in the peers' paths, with how many peers' paths show it. For an AS lookup, **Upstream neighbours** by RIPEstat's power score.
  - **Shortest AS paths:** distinct paths from RIS peers to the origin, with prepends collapsed.
- **Raw RDAP answer:** the registry's JSON, for anything the cards leave out.
- **Asked:** every service the lookup contacted, and the exact RDAP URL.

Worked example (made up, with documentation addresses, which the real tool refuses): you look up `192.0.2.0/24`, which its holder announces only as part of `192.0.0.0/22`. The routing card shows a note that the /24 is not announced on its own and checks `192.0.0.0/22` instead: origin AS64500, RPKI **Valid** with a ROA for `192.0.0.0/22` max /22, seen by 320 of 325 peers.

## What the results do and do not tell you

- Registration data is what the holder told the registry. It can be stale, and an IP's registered owner is not always the one using it (leased or reassigned space).
- Routing data is RIPE RIS's view from its collectors, usually a few hours old. It shows announcements, not where traffic actually flows.
- Adjacent ASNs are what RIS peers see; they are often, but not always, the origin's transit providers.
- RPKI results come from RIPEstat's validator; your own routers may use different validators or not validate at all.
- Answers are capped: 1 MB per RDAP answer, 8 MB per RIPEstat answer, 256 KB of WHOIS text, and a 15 second timeout per request (10 seconds for WHOIS).

## Online activity and privacy

Nothing is sent until you click **Look up** (or click a value in a result). Then:

- The IANA bootstrap files at `data.iana.org` (once a day at most) tell the tool which registry serves the query.
- The registry's RDAP server gets the query over HTTPS; for .com and .net, the registrar's RDAP server too.
- For TLDs without RDAP, `whois.iana.org` and the registry's WHOIS server get the query on TCP port 43.
- With **Routing check** on, `stat.ripe.net` gets the IP, prefix or AS number. Requests carry `sourceapp=net3po`, as RIPEstat asks of applications; nothing identifies you or this computer.

With **Keep results between sessions** on, the last result is saved locally without the raw JSON.

## Export and projects

The **Export** menu saves HTML, PDF, Markdown or text, or adds the result to a project. The report has the registration, contacts, WHOIS text, routing summary with RPKI findings, upstreams, sample paths and the list of sources.

## Platform notes

The same on macOS, Windows and Linux. WHOIS uses outbound TCP port 43, which some corporate networks block; RDAP and RIPEstat use HTTPS.

## Troubleshooting

**"no record found (HTTP 404)".** The registry has no record: the domain is not registered, or the resource belongs to a different registry than IANA lists.

**"the server is rate limiting requests".** Registries limit lookups per minute; wait a minute and try again.

**"no route covers this address in the global table".** The address is registered but not announced on the internet.

**WHOIS times out.** Outbound port 43 is probably blocked on your network. RDAP lookups still work for most TLDs.

**"is a private, reserved or documentation address".** Private and reserved space is not held by any registry; use your own IPAM for those.

## Related tools

[Dig](dig.md) · [DNS Analyzer](dns-analyzer.md) · [Email Header Analyzer](email-analyzer.md) · [IOC Extractor](ioc-extractor.md) · [Visual Traceroute](traceroute.md)
