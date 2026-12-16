# Settings

> App settings, saved on this computer. Open them with the gear button at the top of the sidebar.

**Works offline:** yes · **Needs admin rights:** no

## Remote clients

Chooses the program the [RDP](rdp.md) and [VNC](vnc.md) tools open. Each has three modes:

| Mode | What it does |
|---|---|
| Use an installed client | Picks from the clients found on this computer. With more than one, choose which. The tool shows in the sidebar when at least one is found. |
| Custom program | Any program you pick, with an argument template. The tool shows when a program is set. |
| Off | Hides the tool. |

**Detect again** looks for clients again, for example after installing one.

**Recommended clients for this OS** lists the clients Net3PO works with on the current OS, with install commands to copy where there is a package. It opens on its own when no client is found. Net3PO never installs or downloads a client.

| OS | RDP | VNC |
|---|---|---|
| Windows | Remote Desktop Connection (built in) | TigerVNC, RealVNC, TightVNC, UltraVNC |
| macOS | Windows App (Mac App Store) | Screen Sharing (built in), RealVNC |
| Linux | Remmina (recommended), FreeRDP, KRDC | Remmina (recommended), TigerVNC |

On Debian and Ubuntu, Remmina's RDP and VNC support are separate packages (`remmina-plugin-rdp`, `remmina-plugin-vnc`); without them Remmina opens but cannot connect. A client Net3PO does not find, such as a Flatpak, can be set as a custom program.

### Argument templates

The template is split on spaces into arguments, then placeholders are filled in, so a value with spaces stays one argument.

| Placeholder | Value |
|---|---|
| `{host}` | Host name or address |
| `{port}` | Port |
| `{user}` | User name (an argument that is only an empty `{user}` is left out) |
| `{target}` | `host:port`, IPv6 in brackets |
| `{file}` | RDP only: a temporary `.rdp` file with the address, user and screen mode |

Defaults: RDP `{file}`, VNC `{host}::{port}`. Examples: FreeRDP `/v:{target} /u:{user}`; TigerVNC `{host}::{port}`. There is no password placeholder. On macOS, picking an `.app` opens it with the arguments.

## Updates

| Option | What it does | Default |
|---|---|---|
| Check for updates when Net3PO starts | At each start, asks GitHub for the latest release and shows a message only when a newer version exists. Nothing about you or this computer is sent. A failed check stays quiet. | Off |
| Check for updates now | The same check, on demand; also in About. | |

Updates are never installed without your click. Each download is checked against Net3PO's signing key before it is installed; a download that does not match is refused. See [Installing](../installing.md#updating-and-uninstalling).

## Results

**Keep results between sessions** is off by default: tool results are gone when you quit, as before.

When on, the inputs and results of these tools are saved in the app data folder as you work (a second or two after the last change) and come back at the next launch:

| Tool | What is saved |
|---|---|
| [Ping Sweep](ping-sweep.md) | Form, summary, up to 4,096 rows |
| [Port Scanner](port-scanner.md) | Target, ports, timing, up to 5,000 open ports, summary |
| [Connectivity Monitor](conn-monitor.md) | Targets, options, up to 6,000 samples in all |
| [Traffic Generator](traffic-generator.md) | Both forms, totals, newest 1,000 log events (not a loaded capture) |
| [Dig](dig.md) | Query fields, last answer, last 30 queries |
| [DNS Analyzer](dns-analyzer.md) | Query fields, last report |
| [Regex Builder](regex-builder.md) | Pattern, options, sample text up to 256 KB |
| [Grep Builder](grep-builder.md) | Patterns, options, paths, sample text up to 256 KB |
| [Format Validator](format-validator.md) | Text up to 512 KB, options |
| [LDAPS Tester](ldaps-tester.md) | Last log (newest 500 lines) and result |
| [Obfuscator](obfuscator.md) | Key, mapping without secret values, non-secret selections, reply text |

Never saved: passwords, SNMP communities, SNMPv3 keys, private keys, `user:password@` in URLs, the Obfuscator's pasted text and any secret value it replaced. Longer text than the limit above is not saved at all. The whole file is capped at 3 MB.

With the setting on, quitting (closing the window, **Quit** or Cmd+Q on macOS) asks **Clear saved results before closing?**:

| Button | What it does |
|---|---|
| Clear and quit | Deletes the saved results, then quits. The next launch starts blank. |
| Keep and quit | Saves the latest changes, then quits. |
| Cancel | Stays open. |

The question is skipped when no tool has anything to keep.

**Clear all results now** clears the inputs and results of every tool in the table and deletes the saved file. A tool that is running is left alone and named in the message; stop it and click again. Turning the setting off also deletes the saved file.

Ping Sweep, Traffic Generator and the Obfuscator also have their own **Clear all** button.

## MAC vendor database

The MAC vendor data used by MAC Vendor Lookup and the Switch Port Mapper.

| Control | What it does |
|---|---|
| Status line | Which data is in use (built in, or downloaded from the IEEE), the number of assignments per block, the IEEE date of the data, and when it was downloaded. |
| Check for update | Asks the IEEE for the date of its three registry files (MA-L, MA-M, MA-S) without downloading them, and says whether they are newer than the data in use. |
| Download latest | Downloads the three files (about 6 MB), checks that they hold the full registry, stores them in the app data folder and switches lookups to them at once. A failed, cut-off or suspiciously small download is refused and the current data stays in use. |
| Use built-in data | Shown after a download. Removes the downloaded copy and goes back to the data built into the app. |

Nothing is fetched unless you click. Downloads time out after 2 minutes and files over 64 MB are refused. The downloaded copy is kept across app updates; use **Download latest** again from time to time, or **Use built-in data** after updating the app if the built-in data is newer.

## Where settings are stored

In the app data folder, as `settings`. Saved results, when kept, are in `tool_results`. See [Privacy](../privacy.md).

## Troubleshooting

**Error "unknown placeholder {...} in the argument template".** Only the placeholders above are allowed.

**Error "the custom client ... was not found; check Settings".** The program path is wrong or the program was removed.
