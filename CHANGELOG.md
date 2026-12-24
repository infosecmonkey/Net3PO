# Changelog

Each release reads its notes from the section for its version. The release
build fails if the section is missing. Keep entries short: one line per
change, written for the people using the app. They are shown in the app's
update dialog.

## 0.4.9

- Subnet Calculator has an IPv6 ULA tab: generate a random fd00::/8 /48 (or use the RFC 4193 SHA-1 method from a MAC), list its /64s from any subnet ID, and open it in the calculator to split. A ULA address in the calculator is flagged when it is in fc00::/8 or its Global ID looks hand-picked (fd00::, fd12:3456:789a:: and similar).
- Format Validator converts CSV, TSV and XML to JSON or YAML, and JSON or YAML to CSV or TSV (nested values as JSON text, formula-safe cells), on top of YAML, JSON and TOML. Searching "convert", "yaml to json", "csv to json" and similar now finds it.
- Timestamp Converter has three new tabs. Between: the time between two dates as a calendar difference, exact days, hours, minutes and seconds, weeks and Monday to Friday days, with any clock changes in between. Duration: read and write `1d 2h 3m 4s`, `26:03:04`, ps `2-04:13:07`, .NET `1.02:03:04`, ISO 8601 `P1DT2H` and decimal hours, and add up a list of durations. Meeting grid: the same hours side by side in up to 12 time zones with working hours and the overlap marked; click an hour to copy it in every zone.
- New List Tools (new Text group): turn a column into one comma-separated line and back in one click, sort a list A to Z, naturally (port2 before port10), by number, length or IP address and prefix, reverse or shuffle it, remove duplicates and blank lines, count occurrences, change case, add a prefix, suffix or quotes, split and join on any delimiter, and compare two lists (only in A, only in B, in both).
- New Lorem Ipsum (Text group): placeholder words, sentences or paragraphs, optionally starting with "Lorem ipsum dolor sit amet" and wrapped in `<p>` tags, or exactly N characters for testing field limits.
- New User-Agent Parser (Analysis): browser, engine, OS and device from a User-Agent, with search and AI crawlers, link previews, monitoring, HTTP libraries and security scanners (Nmap, Nuclei, sqlmap, Nikto, ZGrab and more) called out and exploit payloads such as Log4Shell flagged. Reads one string, request headers with Client Hints (real Windows 11 and macOS versions), or combined, JSON and IIS access logs with counts by category, client, OS and device, filters and CSV export. Notes frozen and spoofed strings and how to verify crawlers.

## 0.4.8

- New Speed Test (Troubleshooting): download, upload, latency, jitter and bufferbloat grade against Cloudflare, OVHcloud and Vultr files, LibreSpeed public servers or M-Lab (with its open-data warning), or your own LibreSpeed, OpenSpeedTest or download URL. Automatic server choice by lowest latency, send-from address, expected speed flags (below 70%), saved history with chart and CSV/JSON export, and repeat schedules.
- Client Health Report can run a quick speed test (off by default).
- The Throughput Tester takes addresses from Send To, and the Speed Test hands iperf3 servers to it.

## 0.4.7

- New IPsec Debug Analyzer (Fortinet): paste `diagnose debug application ike -1` output from one FortiGate, or from both ends of the tunnel, and get the cause: proposal mismatch with a side-by-side comparison, pre-shared key, peer ID, phase 2 selectors, missing firewall policy, IKE version, certificates, XAUTH/EAP, DPD and no reply. Built and tested against FortiOS 7.x lab debugs: AUTH ignored by the responder, gw validation failed with the peer ID sent, a request that fell through to another phase 1 (dial-up), phase 2 NO_PROPOSAL_CHOSEN, selectors narrowed to a subset with the traffic left outside, a name filter hiding the dial-up instance, and a debug that saw no IKE traffic at all. With both debugs, exchanges are matched by SPI to show packets lost in one direction and which side rejected the tunnel. Session keys are left out of the timeline and removed by Redact for a ticket. Includes the collection commands and redaction through the Obfuscator.
- Timestamp Converter does date math: type `90 days ago`, `in 6 months`, `2 weeks before <date>` or `<timestamp> + 30d`, or pick an amount, unit and direction. Calendar units follow the chosen zone (DST and month ends handled and noted). Every result shows how far it is from now.
- New Runbooks tab (Workspace): browse, edit and copy runbook templates and start one in a project. Runbooks can ask for values such as the peer address or tunnel name, which fill in the steps and open the step's tool with the value.
- The Branch VPN down runbook now centers on the IPsec Debug Analyzer (both ends), asks for the peer, phase 1 name and WAN interface, and makes the sniffer, config compare, route and flow steps conditional on what the analyzer finds.

## 0.4.6

- New Event ID Lookup (Systems): about 270 Windows event IDs by provider (Security, Active Directory, System, Application, Sysmon, PowerShell, Defender, Remote Desktop, Task Scheduler, Firewall, Group Policy, WMI, AppLocker) with the fields to read and what to watch for, logon types, NTSTATUS, Kerberos result codes and ticket encryption types, and Get-WinEvent and wevtutil commands.
- Event Log Analyzer explains the same larger set of events, decodes Kerberos FailureCode and more NTSTATUS values, and links to Event ID Lookup.
- New Certificate Expiry Watch (Systems): check a saved list of TLS endpoints (STARTTLS for SMTP, IMAP, POP3 and FTP by scheme or port), with warn and fail days, untrusted chains, name mismatches and intermediates that expire first, worst first, re-check while open, and CSV or report export.
- New Permissions Calculator (Systems): chmod modes in octal, ls -l and symbolic form with a clickable grid and setuid, setgid and sticky, umask defaults for new files and directories, POSIX ACLs from getfacl with the rights left after the mask and setfacl commands, and Windows icacls output explained (rights, where they apply, inheritance, risky grants, orphaned SIDs).
- New Cron and Timer Builder (new Systems group): build or paste a cron or systemd OnCalendar schedule, read it in plain English with the next runs in any time zone (DST skips and repeats marked), convert between the two, explain a whole crontab line by line, and write a crontab line, systemd timer and service, Kubernetes CronJob or Windows schtasks command.

## 0.4.5

- New Client Health Report (Troubleshooting): one run checks address and DHCP, gateway, DNS against each server, Wi-Fi signal and SNR, proxy and PAC settings, VPN tunnels, your own targets, clock offset and, optionally, public IP, ISP and captive portal. Each result is graded pass, warn or fail; copy a short summary for the ticket or export a PDF.

## 0.4.4

- New Config Templates (new Automation group): render a Jinja template once per row of CSV, YAML or JSON variables, with common variables for every row and network filters (netmask, wildcard, network, nthhost, Ansible-style ipaddr). Save one file per device or one combined file, keep templates in a library, and start from Cisco and FortiGate examples.

## 0.4.3

- New Cloud CIDR Planner (new Cloud group): carve a VPC, VNet or VCN range into subnets per tier and zone, sized after the addresses AWS, Azure, Google Cloud or Oracle Cloud keep in each subnet, with each tier summarizing into one route. Plans around ranges already in use, lists every reserved address, and exports Terraform, FortiGate address objects or CSV.

## 0.4.2

- New Wi-Fi Site Survey: open a floor plan, set its scale, click where you stand to scan, and see signal, SNR, noise, AP count, co-channel, roaming overlap and link rate heatmaps, with the share of the area that meets your requirement and estimated AP positions. Surveys save to a file and export as a report with the heatmap.
- Export: Include graphs adds a tool's graphs to HTML, PDF, Markdown and text reports, and Save graph saves one as PNG or SVG (Wi-Fi Analyzer, Traceroute, Connectivity Monitor, iPerf, TCP timing, Event Log, SIP ladder).

## 0.4.1

- New Wi-Fi Analyzer: live scan of nearby access points with signal history, a channel graph per band, and decoded beacons (real channel width, WPA2/WPA3 and PMF, Wi-Fi generation, max rate, clients and utilization, 802.11k/v/r). Uses CoreWLAN on macOS (needs location access for names), the Native Wifi API on Windows and NetworkManager on Linux. Sends APs to the Channel Planner overlap check.
- New Wireless group: Wi-Fi Channel Planner (2.4, 5 and 6 GHz channels by domain and width, DFS and PSC marked, AP overlap check), RF Link Budget (EIRP, path loss, fade margin, Fresnel zone, dBm and dBi converter), 802.11 Rate Calculator (MCS rates for Wi-Fi 4 to 7, frame airtime, beacon overhead) and 802.11 Code Lookup (reason and status codes, EAP types, TLS alerts, NPS reason codes).

## 0.4.0

- Runbooks in Projects: add a troubleshooting checklist (Branch VPN down, VoIP one-way audio, Email landing in spam and more) to a project, tick steps with a timestamp, open the tool that checks each step, and note what you found. Save your own templates. Checklists are included in the project export.

## 0.3.9

- New MIB Browser: import MIB files or folders into a library kept between sessions, then browse and search the OID tree with syntax, access, enumerations, indexes and descriptions.
- SNMP Walk and the Trap Receiver show named values from loaded MIBs (for example up(1)), and MIBs loaded there are kept in the same library.
- New SNMP Trap Receiver: v1, v2c and v3 traps and v2c informs (acknowledged) on any UDP port, with MIB names, and rejected traps listed with the reason (wrong community, unknown user, wrong password or cipher).

## 0.3.8

- New mDNS / UPnP Browser: lists Bonjour / DNS-SD services and SSDP / UPnP devices on the local segment, grouped by address, with model, admin page, and flags for remote access services and UPnP port mapping.

## 0.3.7

- New WHOIS / RDAP tool: registration and abuse contacts for domains, IPs, prefixes and AS numbers, with WHOIS for TLDs without RDAP, plus RPKI, visibility, upstreams and AS paths from RIPEstat.
- Send To: right-click a selected IP, network, MAC, domain, URL, hash, timestamp or any text to open it in another tool, filled in.
- In-app updates now show what changed in the new version, with a link to the full release notes.

## 0.3.6

- Config Diff: syntax colors for FortiOS and Cisco configs, HTML/XML, Python, JSON, YAML, JavaScript/TypeScript, shell, PowerShell, SQL and more, picked automatically from the file or chosen from the new syntax menu.
- Config Diff: Open file accepts code files (.html, .py, .json, .yaml and others) directly, with no renaming to .txt.

## 0.3.5

- In-app updates: Check for updates in About and Settings, opt-in check at startup; update files are signed.
- macOS app signed and notarized by Apple.
- Voice group: Call Analyzer and SIP Tester; PCAP clean copy keeps SIP scrubbed for carrier escalation.
- Servers: SFTP (with legacy SCP), FTP and HTTP/HTTPS, each on one or more ports.
- Keep results between sessions; Clear all in Ping Sweep, Obfuscator and Traffic Generator.
- Filter builder, timezone dropdown, PAN-OS scp port, Regex and Grep export.
- Cisco and PAN-OS command builders, serial console, ping sweep, format validator, SSH keys.
