# Net3PO

A free, open-source desktop toolkit for network and security engineers. One
app, many tools, each in its own panel. Runs on macOS, Windows and Linux,
needs no admin rights for the app itself, and sends no telemetry.

## Tools

The sidebar groups tools the way troubleshooting usually goes. Every tool has
a page in the [user manual](docs/manual/README.md), also available inside the
app from the help button.

| Group | Tools |
| --- | --- |
| Workspace | Projects: collect results and notes from several tools and export one report (HTML, PDF, Markdown, text), redacted if needed. Runbooks: step-by-step checklists for known problems that open each tool with your values filled in |
| Analysis | DNS Analyzer (SPF, DMARC, DKIM, MX, DNSSEC, NS), Email Header Analyzer, TLS Inspector, LDAPS Tester (trust, TLS, bind and search, with Active Directory error codes), Certificate Converter (PEM, DER, P7B, PFX; chain and key matching), JWT / SAML Inspector, Windows Event Log, PCAP Inspector (with clean copies for sharing and extraction of HTTP, FTP and TFTP files and G.711 calls), IOC Extractor, User-Agent Parser (browsers, crawlers, HTTP tools and scanners, from single strings, Client Hints or access logs), Config Diff, Format Validator (YAML, JSON, TOML, XML, CSV, INI and .env syntax checks, with YAML type pitfalls and YAML/JSON/TOML conversion), Script Decoder (unwraps obfuscated Python, JavaScript, Bash and PowerShell statically), Encoder Workbench (with a shell command explainer) |
| Analysis | DNS Analyzer (SPF, DMARC, DKIM, MX, DNSSEC, NS), Email Header Analyzer, TLS Inspector, LDAPS Tester (trust, TLS, bind and search, with Active Directory error codes), Certificate Converter (PEM, DER, P7B, PFX; chain and key matching), JWT / SAML Inspector, Windows Event Log, PCAP Inspector (with clean copies for sharing and extraction of HTTP, FTP and TFTP files and G.711 calls), IOC Extractor, Config Diff, Format Validator (YAML, JSON, TOML, XML, CSV, INI and .env syntax checks, with YAML type pitfalls, and conversion between YAML, JSON and TOML, from CSV, TSV and XML, and to CSV and TSV), Script Decoder (unwraps obfuscated Python, JavaScript, Bash and PowerShell statically), Encoder Workbench (with a shell command explainer) |
| Troubleshooting | Dig, DNS Benchmark (UDP, TCP, DoT, DoH), NTP Checker, Ping Sweep (host discovery like `nmap -sn`, plus broadcast ping), Port Scanner (TCP connect), Visual Traceroute with Path MTU, HTTP Troubleshooter, Traffic Generator (TCP, UDP, DNS, HTTP, ICMP and EICAR test traffic, plus session replay from a PCAP), Socket Tools, Connectivity Monitor (with failure log to file), Speed Test (Cloudflare, LibreSpeed, M-Lab or your own server, with bufferbloat grade and history), Throughput Tester (iperf3 compatible), Client Health Report (one-click check with a ticket summary), Network Snapshot, Wake-on-LAN |
| Discovery and SNMP | LLDP / CDP Neighbors, SNMP Walk (v1, v2c, v3), SNMP Sweep, Switch Port Mapper, DHCP Monitor (rogue server detection) |
| Servers | Syslog Server, TFTP Server, SFTP Server (SFTP and legacy SCP for device backups), FTP Server, HTTP Server (HTTP and HTTPS on several ports, Range downloads, optional uploads and Basic auth, self-signed or your own certificate) |
| Voice | Call Analyzer (SIP calls from a capture: ladder diagram, problem flags such as missing ACK and one-way audio, SDP offer/answer comparison, RTP loss and jitter with an estimated MOS, G.711 audio export), SIP Tester (NAPTR/SRV chain checks, OPTIONS ping over UDP, TCP and TLS, REGISTER with digest auth diagnosis, NAT and SIP ALG detection with a built-in echo reflector) |
| Wireless | Wi-Fi Analyzer (live scan of nearby APs with signal history, channel graph and decoded beacons: width, security, generation, load, 802.11k/v/r), Wi-Fi Site Survey (floor plan heatmaps of signal, SNR, noise, AP count, co-channel, roaming overlap and link rate, with coverage against a requirement), Wi-Fi Channel Planner (2.4, 5 and 6 GHz channels by regulatory domain and width, DFS and PSC marked, AP overlap check), RF Link Budget (EIRP, free-space path loss, fade margin, SNR, Fresnel zone, wall losses, dBm and dBi converter), 802.11 Rate Calculator (MCS rates for Wi-Fi 4 to 7, frame airtime, beacon overhead), 802.11 Code Lookup (reason and status codes, EAP types, TLS alerts, NPS reason codes) |
| Cloud | Cloud CIDR Planner (carve a VPC, VNet or VCN into subnets per tier and zone after AWS, Azure, Google Cloud or Oracle reserved addresses, plan around ranges in use, export Terraform, FortiGate address objects or CSV) |
| Automation | Config Templates (Jinja template rendered once per row of CSV, YAML or JSON variables, with common variables, network filters for masks, wildcards and hosts, Ansible-style ipaddr, a template library, one file per device or one combined file) |
| Systems | Permissions Calculator (chmod octal, ls -l and symbolic clauses both ways with setuid, setgid and sticky, umask defaults, POSIX ACLs from getfacl with effective rights and setfacl commands, Windows icacls output explained), Cron and Timer Builder (cron and systemd OnCalendar both ways, plain English, next runs in any time zone with DST notes, explain a whole crontab, write crontab lines, systemd units, a Kubernetes CronJob or schtasks), Event ID Lookup (Windows event IDs by provider with the fields to read, logon types, NTSTATUS, Kerberos result codes and encryption types, Get-WinEvent and wevtutil commands), Certificate Expiry Watch (a saved list of TLS endpoints with STARTTLS for mail and FTP, days left, untrusted chains, name mismatches and intermediates that expire first, re-check while open, CSV) |
| Remote | SSH (OS keychain secrets, host key pinning, tabs), Serial Console (USB serial adapters, chipset detection, session logs), SFTP, and RDP and VNC launchers for the installed clients, all sharing one set of connection groups |
| Text | Lorem Ipsum (placeholder words, sentences or paragraphs, or an exact number of characters for field-limit tests) |
| Utilities | Subnet Calculator (IPv4/IPv6, splitting, IPv6 ULA generator), Timestamp Converter, Hash Calculator, MTU Calculator, Regex Builder, Grep Builder, Packet Filter Builder, MAC Vendor Lookup, Obfuscator (remove IPs, names, accounts, secrets, MACs and serials before pasting into an AI assistant or a ticket, then restore the reply) |
| Text | List Tools (sort naturally or by IP and prefix, remove duplicates, count, trim, change case, add prefixes, suffixes and quotes, split and join on any delimiter, compare two lists) |
| Utilities | Subnet Calculator (IPv4/IPv6, splitting), Timestamp Converter, Hash Calculator, MTU Calculator, Regex Builder, Grep Builder, Packet Filter Builder, MAC Vendor Lookup, Obfuscator (remove IPs, names, accounts, secrets, MACs and serials before pasting into an AI assistant or a ticket, then restore the reply) |
| Fortinet | Fortinet Command Builder, FortiGate Sniffer to PCAP, Debug Flow Parser, IPsec Debug Analyzer (IKE debug from one or both ends: proposal, PSK, ID, selector and policy failures, packets lost in one direction), Session List Parser (`diagnose sys session list` with decoded flags and offload reasons) |
| Cisco | Cisco IOS Command Builder (IOS-XE, Catalyst 9000, classic IOS 15.x), Cisco FTD Command Builder (packet-tracer, capture with trace, Lina and Snort checks) |
| Palo Alto Networks | PAN-OS Command Builder (packet-diag flow and capture stages, legacy and Advanced Routing Engine) |

## Build from source

Requirements: Rust stable, Node.js 22+, pnpm, and the
[Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS.

```sh
pnpm install
pnpm tauri dev      # run with hot reload
pnpm tauri build    # installer for the current OS
```

Checks run in CI on macOS, Windows and Ubuntu:

```sh
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
pnpm check
```

The MAC vendor database is embedded from a committed IEEE registry snapshot
(`src-tauri/oui/`). Refresh it with `pnpm oui:snapshot` before a release, or
build with `OUI_REFRESH=1` to fetch the live registry. `OUI_OFFLINE=1` uses a
small seed set for fast test builds.

## Feedback and support

No email needed; everything goes through GitHub (a free account is enough):

- **Found a bug?** [Open a bug report](https://github.com/infosecmonkey/Net3PO/issues/new?template=bug_report.yml). The form asks for the tool, your OS and the version from About.
- **Have an idea?** [Request a feature](https://github.com/infosecmonkey/Net3PO/issues/new?template=feature_request.yml).
- **Questions or general feedback?** Start a thread in [Discussions](https://github.com/infosecmonkey/Net3PO/discussions).
- **Security problem?** Report it [privately](https://github.com/infosecmonkey/Net3PO/security/advisories/new), never in a public issue.

Please leave out passwords, keys and real customer data when you post.

## Download

Installers for macOS, Windows and Linux are on the
[Releases page](https://github.com/infosecmonkey/Net3PO/releases/latest),
with install notes and SHA-256 checksums.

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Report security problems privately as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party
licenses are listed in `static/third-party-notices.txt` and in the app under
About.
