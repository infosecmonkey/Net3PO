# User-Agent Parser

> Read a User-Agent string, a request's headers or a web server log: browser, engine, operating system and device, with search and AI crawlers, HTTP libraries and security scanners called out.

**Sidebar group:** Analysis · **Works offline:** yes (nothing is looked up) · **Needs admin rights:** no

## When to use it

- A ticket or log has a User-Agent and you need to know which browser, OS and device it is.
- You have an access log and want to see who is hitting a site: real browsers, search crawlers, AI crawlers, monitoring, scripts or scanners.
- A WAF or SIEM alert shows an odd User-Agent and you need to know whether it is a scanner (Nmap, Nuclei, sqlmap, Nikto, ZGrab) or an exploit attempt such as Log4Shell.
- Someone says "it only fails on Windows 11" or "on the latest macOS" and you need the real version, which the User-Agent alone does not give.

## Quick start

1. Open **User-Agent Parser** from the Analysis group.
2. Paste into the box, or click **Open log file**. Results update as you type.
3. With one User-Agent you get a card with every field and notes.
4. With many you get counts by category, client, operating system and device, and a table. Click a count to filter by it, or use the filter box, the category list and **Flagged only**.
5. Click a row to see its fields and notes.
6. Use **Copy CSV**, **Save CSV** or **Export**.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Text box | What to parse. See the accepted input below. | Empty. Up to 5 MB. |
| Open log file | Reads a log or text file. | The first 5 MB of larger files, ending on a whole line. |
| Clear | Empties the box and the results. | |
| Filter | Shows rows whose User-Agent, client or OS contains the text. | Case-insensitive |
| Category | Shows one category only. | All categories |
| Flagged only | Shows scanners and attack payloads only. | Off |

### Accepted input

- **One User-Agent per line**, quoted or not.
- **Request headers**, such as a copy from browser developer tools or a proxy: the `User-Agent` line is read, other headers and the request line are skipped. `Sec-CH-UA`, `Sec-CH-UA-Full-Version-List`, `Sec-CH-UA-Platform`, `Sec-CH-UA-Platform-Version`, `Sec-CH-UA-Mobile`, `Sec-CH-UA-Model`, `Sec-CH-UA-Arch` and `Sec-CH-UA-Bitness` (Client Hints) are used when one User-Agent is pasted with them, or on their own.
- **Combined or common log format** (Apache, nginx, many proxies and load balancers): the third quoted field, after the request and the referer. Extra quoted fields after it are ignored.
- **JSON or key=value logs** with a `user_agent`, `userAgent`, `useragent`, `user-agent`, `http_user_agent`, `agent` or `ua` field.
- **IIS W3C logs**, where the User-Agent is written with `+` for spaces. `#` comment lines are skipped.

The line under the result says how the text was read ("read as web server log") and how many other lines were skipped.

## Reading the results

### Fields

| Field | What it means |
|---|---|
| Category | Browser, App or in-app browser, Search crawler, AI crawler, SEO crawler, Link preview, Monitoring, Headless browser, HTTP library or tool, OS service, Security scanner, Attack payload, Other bot, Unknown. |
| Bot or tool | The crawler, tool or library name and version, when the User-Agent names one. |
| Browser | Browser and version. In-app browsers (Facebook, Instagram, WeChat, TikTok and others), Android WebView and iOS app webviews are named as such. |
| Engine | Blink, WebKit, Gecko, Trident, EdgeHTML or Presto, with its version. |
| Operating system | Windows (NT version mapped to a name), macOS (with its name), iOS and iPadOS, Android, ChromeOS, Linux and common distributions, BSDs, TV and console systems. |
| Architecture | x64, x86, ARM64 or ARM when the string says so. |
| Device | Desktop, Mobile, Tablet, TV, Console, Wearable or Bot or tool, with the vendor and model when present (Android model codes such as `SM-S918B` are mapped to their maker). |

Security scanners and attack payloads are **flagged**: the category badge and the row turn red, and the count of flagged requests is shown above the table.

### Notes you may see

- **Windows 10 and 11 both send Windows NT 10.0.** Paste the request's `Sec-CH-UA-Platform-Version` to tell them apart: 13 or higher is Windows 11.
- **Browsers report macOS 10.15.7.** Every macOS since 11 Big Sur sends 10.15.7 (Firefox: 10.15). `Sec-CH-UA-Platform-Version` has the real version. iPads also send the desktop Safari User-Agent by default, and Apple silicon Macs still say Intel.
- **Chrome reduced User-Agent.** Chrome sends only its major version (`131.0.0.0`) and, on Android, `Android 10; K` in place of the real version and model.
- **Safari 26 keeps the OS version at 18.x** on iPhone and iPad, so the device probably runs iOS 26 or later.
- **Old browser versions** (Chrome, Edge or Firefox from before 2023, Safari before 16, any Internet Explorer). Common in scanners and scripts that copy a stale string, and on unpatched devices.
- **Impossible combinations**, such as Safari newer than 5.1 on Windows, both iOS and Windows, or Internet Explorer 10 on Windows 10. The string is spoofed.
- **Anyone can claim to be Googlebot.** Search crawler notes say how to verify the source: for Googlebot, reverse DNS should end in googlebot.com, google.com or googleusercontent.com and resolve back to the same address. Use [Dig](dig.md) for the PTR and forward lookups.
- **Client Hints say X but the User-Agent says Y.** One of them was changed, by spoofing, an extension or a privacy setting.
- **Attack payload.** The User-Agent holds an exploit string: Log4Shell (`${jndi:`), Shellshock (`() {`), SQL, script, template, command or path traversal injection.
- **Empty User-Agent**, a bare `Mozilla/5.0`, control or non-ASCII characters, or a string longer than 512 bytes: scripts and tools, not browsers.

## What the results do and do not tell you

- The User-Agent is set by the client. Every name here is what the client claims, not proof.
- Rules are built in and cover common browsers, operating systems, devices, crawlers, libraries and scanners. A rare app or a new crawler may show as **Unknown** or **Other bot**; the raw string is always shown.
- Models are what the string says. Apple devices do not send a model, and Chrome's reduced User-Agent hides Android models unless Client Hints are pasted.
- Limits: 5 MB of input, 4 KB per User-Agent (longer ones are cut and marked), 20,000 distinct User-Agents (repeats of those are still counted). The table shows the first 500 rows; CSV and Export include all of them.

## Online activity and privacy

Nothing goes online. Nothing is saved unless you save a CSV, export or add to a project.

## Export and projects

**Copy CSV** and **Save CSV** write the rows that are shown (after filters) with the count, category, flag, agent, browser, engine, OS, architecture, device, vendor, model, first line, User-Agent and notes. Values that start with `=`, `+`, `-` or `@` are prefixed so spreadsheets do not run them as formulas.

The **Export** menu offers HTML, PDF, Markdown, Plain text, **Redacted...** and **Add to project**. See [Export and redaction](../export-and-redaction.md) and [Projects and notes](../projects-and-notes.md). For one User-Agent the report has its fields and notes. For many it has counts by category, client, operating system and device, the flagged User-Agents, and up to 2,000 rows.

## Platform notes

No differences between macOS, Windows and Linux.

## Troubleshooting

**"No User-Agent found in the text."** Every line was a header other than User-Agent, a comment or blank.

**Log lines show the whole line as the User-Agent.** The log format was not recognized. Copy the User-Agent field out with the [Grep Builder](grep-builder.md) or [Regex Builder](regex-builder.md), or export the field alone from the SIEM.

**Client Hints were not applied.** They are used only when one User-Agent is pasted. Paste a single request's headers.

## Related tools

- [IOC Extractor](ioc-extractor.md) for the addresses in the same log.
- [Dig](dig.md) to verify a crawler by reverse and forward DNS.
- [HTTP Troubleshooter](http-troubleshooter.md) to send a request with a chosen User-Agent.
