# Privacy and data

Net3PO has no accounts, no telemetry, no analytics and no automatic update checks. It sends
nothing anywhere unless you click a button that does a network job.

## What goes on the network, and when

- **Offline tools never use the network:** Subnet Calculator, Timestamp Converter, Hash
  Calculator, MTU Calculator, Regex Builder, Grep Builder, Packet Filter Builder, MAC Vendor Lookup
  (the vendor database is bundled; Settings can download a newer copy when you click), Obfuscator, Config Diff, Script Decoder, Encoder Workbench, IOC
  Extractor, PCAP Inspector, Windows Event Log, JWT / SAML Inspector, Certificate Converter, Debug Flow Parser, Session List Parser,
  FortiGate Sniffer to PCAP, the Fortinet Command Builder and Network Snapshot (which reads
  local configuration with the OS's own commands). Serial Console talks only to the serial port
  you open, never the network.
- **Network tools send traffic only to the target you enter, only when you click:** Dig, DNS
  Analyzer, NTP Checker, Ping Sweep, Port Scanner, Visual Traceroute, HTTP Troubleshooter, Traffic Generator, Socket Tools,
  Connectivity Monitor, Throughput Tester (client mode), Wake-on-LAN, SNMP Walk and Sweep, Switch Port Mapper, TLS Inspector, LDAPS Tester,
  SSH and SFTP. Ping Sweep sends ICMP echo requests and TCP connection attempts (ports 443 and 80
  by default) to every address in the range you enter, or one ICMP echo to the broadcast address
  in broadcast mode, then reads the local ARP table and looks up PTR names through your system
  resolver. DNS Benchmark queries only the resolvers you tick, only when you click **Run**. RDP and VNC send nothing themselves: they open your installed
  client, which connects to the host you pick.
- **Listeners accept traffic only while running:** Syslog Server, TFTP Server, SFTP Server, FTP Server, SNMP Trap Receiver, DHCP Monitor and
  the Throughput Tester in server mode
  listen on a port from **Start** until **Stop**.
- **Optional online lookups** are separate buttons and say what they contact. For example the
  Email Header Analyzer can look up a sending IP in the regional internet registry (RDAP);
  without the click, header analysis stays offline.
- **WHOIS / RDAP** asks the registry's RDAP server (or WHOIS on port 43) about what you typed,
  and, with its routing check on, RIPEstat (`stat.ripe.net`). Only when you click **Look up**.
- **mDNS / UPnP Browser** sends multicast queries on the local link and reads UPnP description
  files from devices on the same segment, only when you click **Browse**. Nothing goes to the internet.
- **Update checks** happen only when you click **Check for updates**, or at startup if you
  turned that on in Settings (off by default). The check downloads a small `latest.json` file
  from the project's GitHub releases; an update is downloaded only when you click **Install
  and restart**. No identifier, usage data or system details are sent.
- **MAC vendor database updates** happen only when you click **Check for update** or
  **Download latest** in Settings: the app contacts `standards-oui.ieee.org` for the IEEE
  registry files. Lookups themselves never go online.
- **Links in tokens are never followed.** For example the JWT inspector shows `jku` and `x5u`
  URLs but never fetches them.

## What is stored on this computer

| Data | Where |
|---|---|
| Projects, saved results and notes | App data folder, `projects/` |
| Saved SSH hosts and known host keys | App data folder |
| Saved RDP and VNC hosts, and app settings (which remote clients to open) | App data folder (`rdp_hosts`, `vnc_hosts`, `settings`) |
| SSH passwords and key passphrases | OS keychain (macOS Keychain, Windows Credential Manager, Linux Secret Service), only if you choose to save them |
| Network snapshots | App data folder, `snapshots/` |
| Downloaded MAC vendor database (only if you downloaded one) | App data folder, `mac-vendor/` |
| Tool history and settings (for example recent targets) | App data folder |
| Unsaved note draft, sidebar layout, redaction settings | App's local web storage |
| Serial Console line settings per port (baud, framing, Enter mode, echo) | App data folder (`serial_settings`) |
| LDAPS Tester form (never passwords) | App data folder (`ldaps_settings`) |
| Obfuscator categories, rules and exclusions (its mapping only with Keep results between sessions on, never secret values) | App data folder (`obfuscator_settings`) |
| Tool inputs and results, only with **Keep results between sessions** on in Settings (never passwords, communities or keys) | App data folder (`tool_results`) |

App data folder:

- **macOS:** `~/Library/Application Support/com.infosecops.omnipacket/`
- **Windows:** `%APPDATA%\com.infosecops.omnipacket\`
- **Linux:** `~/.local/share/com.infosecops.omnipacket/`

(The folder keeps the project's original internal name so data carries over between versions.)

To remove everything, uninstall the app, delete that folder, and remove any "OmniPacket SSH"
entries from your OS keychain.

## Files you open

Captures, logs and configs you open are read locally and stay where they are. Net3PO does not
copy them anywhere. A result is written to disk only when you export it or add it to a project, when you turn on
**Log to file** in the Connectivity Monitor, which appends to the file you choose, or when you turn on
**Keep results between sessions** in Settings.

## Reports

Reports never include passwords, SNMP communities, SNMPv3 keys or private keys. Use
[redacted export](export-and-redaction.md#redacted-export) to replace addresses, names and other
identifying values before sharing.
