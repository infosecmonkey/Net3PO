# Speed Test

> Download, upload, latency, jitter and latency under load (bufferbloat) to a public speed test server or your own.

**Sidebar group:** Troubleshooting · **Works offline:** no (it moves real data to the server you pick, only when you click Start) · **Needs admin rights:** no

## When to use it

- A user says "the internet is slow". Run it, compare with the plan speed, and attach the result to the ticket.
- Calls and video stutter only while someone uploads: the bufferbloat grade shows it.
- Compare Wi-Fi and wired, or two WAN links, by choosing the address to send from.
- Catch evening slowdowns with a repeat schedule, then export the history for the ISP.
- Test to your own server (LibreSpeed, OpenSpeedTest, any large file) to keep the internet out of the path.

## Quick start

1. Leave **Server** on **Automatic (lowest latency)** and **Test** on **Standard**.
2. Optional: enter the plan's **Expected down** and **Expected up** in Mbps.
3. Click **Start**. It measures idle latency, then download, then upload, with a live graph.
4. Read the tiles: download, upload, idle latency and jitter, and the bufferbloat grade.
5. Use **Export** to save the result or add it to a project.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Server | **Automatic** measures the connect time to every built-in server (and LibreSpeed servers, once loaded) and tests the fastest to answer. Or pick one. | Automatic |
| Test | **Standard**: 10 s each way, 6 streams, stop at 1 GB. **Quick**: 5 s each way, 4 streams, 250 MB. **Custom**: set your own. | Standard |
| Seconds each way, Streams, Data cap | Custom only. The cap stops a transfer early: download may use 70% of it, upload the rest. | 2 to 30 s, 1 to 16 streams, 10 to 10,000 MB |
| Send from | Bind every connection to one local address, to test one interface or WAN. | Any interface |
| Expected down / up | The plan speed. Results below 70% of it are flagged, here and in the history. | Empty: no check |
| Load LibreSpeed servers | Fetches the public LibreSpeed list from librespeed.org and adds it to the picker and to automatic selection. | Not loaded |
| Repeat every N min, M runs | Runs now, then every N minutes, M runs in total. Keeps going while you use other tools; stops when the app closes. | 1 to 1440 min, 2 to 288 runs |

### Built-in servers

| Server | Down | Up | Notes |
|---|---|---|---|
| Cloudflare (nearest) | yes | yes | Anycast: answers from the nearest Cloudflare city. Also reports your public IP. |
| OVHcloud: Roubaix, Beauharnois, Vint Hill | yes | no | Large test files. |
| Vultr: about 30 regions | yes | no | Large test files. Vultr allows one connection per address, so these use one stream. |
| LibreSpeed public servers | yes | yes | Volunteer servers, loaded on request. Quality varies. |
| M-Lab NDT7 (nearest) | yes | yes | Never picked automatically. **M-Lab publishes every result, including your public IP, as open data.** One TCP stream by design. |

Ookla Speedtest.net and Fast.com are not included: their terms do not allow third-party clients.

### My servers

**Add server** saves a server of one of these types:

| Type | URL to enter | What is used |
|---|---|---|
| LibreSpeed | The site root or its `/backend` folder | `backend/garbage.php` (download), `backend/empty.php` (upload), `backend/getIP.php` (public IP) |
| OpenSpeedTest | `http://host:3000` or `https://host:3001` | `/downloading` and `/upload` |
| Download URL | Any large file over HTTP or HTTPS, plus an optional upload URL that accepts a POST | The file, read again until time is up |
| iperf3 server | Host or IP, optional `:port` | **Open in Throughput Tester** opens the [Throughput Tester](iperf.md) with the host filled in |

**Accept self-signed certificate** turns off certificate checks for that server only, for lab boxes. Saved servers live in `speedtest_servers.json` in the app data folder.

## Reading the results

- **Download / Upload**: the average rate over the test, leaving out the first second while TCP ramps up. **Peak** is the best one-second rate.
- **Latency (idle)**: median TCP connect time to the server before any load, with jitter (the average change between samples) and lost probes.
- **Bufferbloat**: how much latency rises while the link is full, measured every 0.4 s during each transfer. The grade uses the worse direction: under 5 ms A+, 30 ms A, 60 ms B, 200 ms C, 400 ms D, else F. C or worse means calls and games suffer while the link is busy; smart queue (SQM, fq_codel, CAKE) on the router usually fixes it.
- Flags show when a result is below 70% of the expected speed.
- **Picked from** lists the connect time to each candidate when the server was chosen automatically.

### Worked example

A home office on a 500/50 Mbps plan: Expected down 500, Expected up 50. The result shows 470 Mbps down, 21 Mbps up, idle latency 9 ms, bufferbloat D (loaded 310 ms up). Upload is flagged at 42% of 50 Mbps. The grade and the low upload point at the upstream link: check the modem and the ISP's upload provisioning, and turn on SQM on the router.

### History

Every finished run is saved on this computer (the last 500). The chart shows download and upload over the last 100 runs, with the expected download as a dashed line. **CSV** and **JSON** save the whole history; **Export** makes a report or adds it to a project; **Clear** deletes it.

## What the results do and do not tell you

- A speed test measures this computer to one server at one moment. Wi-Fi, other traffic, the server's own load and the path all lower it. Compare several servers and runs before blaming the ISP.
- Latency here is the TCP connect time, close to a ping but through the same ports as the test.
- Download-only servers give no upload or upload bufferbloat.
- A fast link (over about 1 Gbps) may need more streams, or a wired connection, to fill.

## Online activity and privacy

Only when you click Start (or a schedule runs), the test sends and receives real data, up to the data cap, to the chosen server. Automatic selection also opens one or two TCP connections to each candidate. Cloudflare and LibreSpeed tests also ask that server for your public IP. **Load LibreSpeed servers** fetches the list from librespeed.org. M-Lab is asked for its nearest server (`locate.measurementlab.net`) and publishes the result. Nothing else is sent. The user agent is `Net3PO/<version>`.

## Platform notes

Works the same on macOS, Windows and Linux. **Send from** lists the computer's addresses; if a server has no address of the same IP version, the test says so.

## Related tools

- [Throughput Tester](iperf.md) for iperf3 between two points you control.
- [Client Health Report](health-report.md) can run a quick speed test as one of its checks.
- [Connectivity Monitor](conn-monitor.md) for latency and loss over hours.
