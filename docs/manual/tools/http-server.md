# HTTP Server

> Serve a chosen folder over HTTP and HTTPS on one or more ports, with resumable downloads, optional uploads and Basic auth, and a live access log.

**Sidebar group:** Servers · **Works offline:** yes on the local network (it listens only while you run it) · **Needs admin rights:** only to bind a port below 1024 on some systems (see Platform notes)

## When to use it

- Push firmware, images or licence files to a switch, firewall or AP with `copy http://...` or `execute restore image http ...`, faster and more reliable than TFTP.
- Collect config backups or tech-support bundles from devices that can upload with HTTP PUT or a form.
- Give a lab host, a browser or a script a quick download target, plain or TLS, to test a firewall policy, proxy, SSL inspection or IPS profile.
- Act as a known server for throughput and traffic tests (large files, Range requests, many connections).

## Quick start

1. Click **Choose folder** and pick the folder to serve.
2. Leave **HTTP ports** at `8080` and **HTTPS ports** at `8443`, or enter your own lists such as `80, 8080` and `443, 8443`. Either list may be empty.
3. Leave **Bind address** on **All IPv4 (0.0.0.0)**, or pick one interface address.
4. Tick **Allow uploads** only if a device needs to send files to you. Tick **Basic auth** to require a user name and password.
5. Click **Start**. The status line shows the folder, address, ports and mode.
6. Pick the host in **Client commands**, type a file name, and copy a `curl` or `wget` line, or point the device at `http://192.0.2.50:8080/<file>`.
7. Watch the **Access log**. Click **Stop** when done.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Choose folder | The root folder. Every request is confined to it and its subfolders. | Required |
| Bind address | Address to listen on: all IPv4, all IPv6, loopback, or one local interface address. | All IPv4 (0.0.0.0) |
| HTTP ports | Plain HTTP ports, separated by commas or spaces. Empty means no plain HTTP. | 8080; up to 16 ports, 1 to 65535 |
| HTTPS ports | TLS ports. Empty means no HTTPS. A port cannot be in both lists. | 8443; up to 16 ports |
| Max connections | Connections served at once across all ports. Extra connections are closed at once and counted as refused. | 64; 1 to 4096 |
| Allow uploads (PUT and form) | Accept `PUT /path/name` and HTML form uploads (`POST` to a folder URL). When off, both answer 403. | Off |
| Max upload (MB) | Largest single upload. Larger uploads answer 413 and leave nothing behind. | 1024; at least 1 |
| Basic auth | Require this user name and password on every request. | Off |
| HTTPS certificate | **Self-signed (generated)** or **Certificate files (PEM or PFX)**. Shown when HTTPS ports are set. | Self-signed |
| Regenerate | Make a new key and self-signed certificate for the current host name and addresses. | |
| Certificate or PFX / Private key / password | Your certificate (PEM or DER, chain allowed) and its key, or one PFX/P12 holding both. The password unlocks an encrypted key or PFX. **Check** loads them and shows the details. | |

When uploads are on and the server is stopped, the panel warns that any client that can reach the ports can create or replace files. With Basic auth and an HTTP port it warns that the password crosses the network in clear text.

### What the server does

- `GET` and `HEAD` on a file send it with `Content-Length`, `Content-Type` by extension (unknown types as `application/octet-stream`), `Last-Modified` and `Accept-Ranges: bytes`.
- A single `Range` (for example `bytes=1000-`, `bytes=0-99`, `bytes=-500`) answers 206 with `Content-Range`, so `curl -C -` and `wget -c` resume. A range past the end answers 416. Multi-range requests get the whole file. `If-Range` with a stale date gets the whole file.
- A folder URL without a trailing slash redirects (301) to the slash form. A folder with `index.html` serves that file; otherwise it shows a listing (folders first, names escaped, sizes and local modification times, at most 10,000 entries). With uploads on, the listing has an upload form.
- `PUT /sub/name` stores the body as `name` in the existing folder `sub`. 201 for a new file, 200 when it replaced one.
- `POST` to a folder URL with `multipart/form-data` stores each file field in that folder (up to 64 parts), then answers 303 back to the listing with the list of saved files. The form parser is built in (no extra library).
- `OPTIONS` answers 204 with `Allow`. Other methods answer 405.

## Reading the results

The status line reads, for example, `Serving /Users/me/fw on 0.0.0.0 (HTTP 8080, HTTPS 8443), read-only`, then `Stopped.` after Stop.

The counters line: requests, bytes sent, bytes received, active connections, and, when non-zero, connections refused at the limit and log lines dropped.

**Client commands** builds `curl` and `wget` lines for the chosen host and file name: download, resume (`curl -C - -O`, `wget -c`), HTTPS (`curl -k` and `wget --no-check-certificate` with the self-signed certificate), and uploads (`curl -T`) when uploads are on. With Basic auth the lines use `-u <user>` and `--ask-password`, so the tool prompts for the password; it is never written into the commands.

The **Access log**, newest first:

- **Time**: when the request arrived (local time).
- **Client**: the client address and port.
- **TLS**: shown for HTTPS requests.
- **Method** and **Path**: the decoded request path as sent, so traversal attempts are visible.
- **Status**: green 2xx, blue 3xx, amber 4xx, red 5xx.
- **Bytes**: body bytes received for uploads, otherwise body bytes sent.
- **ms**: from the request to the end of the response body, so a long download shows its full time.
- **Note**: the reason for errors (`path escapes the served folder`, `uploads are off`, `wrong credentials`), the range sent (`range 0-1048575`), `created` or `replaced`, `user <name>` with Basic auth, and `incomplete: client stopped after N bytes` when a client disconnects mid-download.

Rows in red without a method are connection notices: TLS handshakes that failed or timed out (for example a plain HTTP request on an HTTPS port, or a client that rejects the self-signed certificate) and connections refused at the limit.

The table keeps the newest 2,000 rows. Under heavy load the server sends the log in batches about three times a second, at most 1,000 lines per batch; extra lines are counted as dropped, while the counters stay exact.

Worked example. A switch at `192.0.2.20` runs `copy http://192.0.2.50:8080/fw.bin flash:`. The log shows `192.0.2.20:51544`, `GET`, `/fw.bin`, `200`, `48.2 MB`. A later `curl -k -C - -O https://192.0.2.50:8443/fw.bin` from `198.51.100.7` after an interrupted download shows `TLS`, `206` and `range 31457280-50593791`. A request for `/../secret` shows `403` and `path escapes the served folder`.

## What the results do and do not tell you

- `200` with the full byte count means the server sent everything; it does not prove the device stored it. Verify firmware with the [Hash Calculator](hash-calculator.md).
- Paths are percent-decoded, then any `..` segment, backslash, NUL or control character is refused (on Windows also `:`, for drive letters and alternate data streams). The resolved path, with symlinks followed, must stay inside the folder, so a symlink pointing outside is refused with 403.
- Uploads go into existing folders only; folders are not created. Each upload is received into a hidden temporary file (`.net3po-upload-...part`) beside the target and renamed into place when complete, so a failed or oversized upload leaves any existing file untouched and a link at the target name is replaced, not followed. Form uploads keep only the last part of the file name and refuse names with `:`, control characters or reserved Windows device names (`CON`, `NUL`, `COM1` and so on).
- Limits on every connection: 15 seconds to send the request headers, at most 100 headers and 64 KB of request head, 10 seconds for the TLS handshake, and the connection closes after 120 seconds with no bytes moving either way. Keep-alive is on.
- HTTP/1.1 only (no HTTP/2). TLS 1.2 and 1.3 through rustls; ALPN offers `http/1.1`.
- Basic auth compares SHA-256 digests in constant time; the server keeps only those digests, not the password. Basic auth on a plain HTTP port is readable by anyone on the path.
- The self-signed certificate is ECDSA P-256, valid from one day before generation for 397 days, with `localhost`, the host name, `127.0.0.1`, `::1` and this computer's interface addresses (IPv6 link-local excluded) as names. If your addresses change, click **Regenerate**. Clients will still warn that it is not trusted; compare the SHA-256 fingerprint shown in the panel.
- With your own certificate the chain is ordered leaf first from what the files contain, and the key must match the leaf. RSA, ECDSA P-256/P-384 and Ed25519 keys work.

## Online activity and privacy

The server listens on the chosen ports only between **Start** and **Stop**. Any host that can reach a port can list and download everything in the folder (subject to Basic auth), and with uploads on, write to it. Serve a folder that holds only what you need.

The self-signed key and certificate are stored in the app data folder under `http-server/` (`key.pem` and `cert.pem`, owner read and write only on macOS and Linux). Your own certificate files are read where they are; their password, the Basic auth password and the log are kept in memory only. Settings and the log survive switching tools but not restarting the app.

## Export and projects

**Export CSV** saves the access log, oldest first, with time (ISO 8601 UTC), client, TLS, method, path, status, bytes, duration, user and note. Passwords never appear in it. There is no "Add to project" for this tool.

## Platform notes

- Linux refuses ports below 1024 (such as 80 and 443) without root. Recent macOS and Windows allow them. The app never needs to run as admin: when binding fails with a permission error, the panel offers **Use 8080 / 8443 (no admin needed)**. On Linux you can instead grant only the low-port capability to the app binary (`sudo setcap cap_net_bind_service=+ep <path to app>`).
- The OS firewall must allow inbound TCP on the ports. Windows Defender Firewall and the macOS application firewall may prompt the first time; allow the app.
- Binding `::` on macOS and Linux usually accepts IPv4 clients too (dual stack); on Windows it is IPv6 only. Bind `0.0.0.0` when IPv4 clients must reach it.

## Troubleshooting

**Error "choose a folder to serve" or "the chosen folder does not exist".** Pick the folder again.

**Error "enter at least one HTTP or HTTPS port" or "HTTP ports: not a port (1 to 65535): ...".** Fix the port lists; separate ports with commas or spaces.

**Error "port N is in both the HTTP and HTTPS lists".** A port speaks either plain HTTP or TLS. Remove it from one list.

**Error "cannot bind TCP port 443: permission denied. Ports below 1024 need admin/root on this OS; try a high port such as 8443."** Click **Use 8080 / 8443 (no admin needed)**.

**Error "cannot bind TCP port N: already in use by another program."** Another web server or tool holds the port. Stop it or choose another port.

**Error "cannot bind 192.0.2.50: that address is not on this machine."** The interface address changed or went away. Pick another bind address.

**Error "the key is encrypted; enter its password", "wrong password for the key or PFX", "no private key found" or "the private key does not match the certificate".** Enter the password, choose the matching key file, or use a PFX that holds the key.

**Client says the certificate is not trusted.** Expected with the self-signed certificate. Use `curl -k`, accept the warning after checking the fingerprint, or load a certificate the client trusts.

**Log shows "TLS handshake failed: ...".** The client spoke plain HTTP to an HTTPS port, rejected the certificate, or offered no common TLS version or cipher.

**Client gets 401.** Basic auth is on and the client sent no or wrong credentials (the note says which).

**Client gets 403 with "uploads are off", or 409 "parent folder does not exist".** Turn on **Allow uploads**, or create the target subfolder first.

**Client gets 413.** The upload is bigger than **Max upload (MB)**.

**Nothing appears in the log and the client times out.** The request is not reaching this computer. Check the address, port, bind address and the OS firewall. If the counters show refused connections, raise **Max connections**.

## Related tools

- [TFTP Server](tftp-server.md)
- [Syslog Server](syslog-server.md)
- [Hash Calculator](hash-calculator.md)
- [TLS Inspector](tls-inspector.md) (check the certificate the server presents)
- [HTTP Troubleshooter](http-troubleshooter.md)
- [Traffic Generator](traffic-generator.md)
