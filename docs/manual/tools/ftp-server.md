# FTP Server

> Serve a chosen folder over FTP with a login, passive and active mode, and a live activity log, for lab transfers and devices that only speak FTP.

**Sidebar group:** Servers · **Works offline:** yes on the local network (it listens only while you run it) · **Needs admin rights:** only to bind a control port below 1024, such as 21 (see Platform notes)

## When to use it

- Load firmware or an image onto a switch, firewall, phone or appliance that offers FTP but not SCP or HTTP.
- Receive configuration backups or core dumps from a device (`copy running-config ftp:` or the vendor equivalent).
- Give a test client a drop box folder (write-only) to prove uploads pass a firewall, NAT or proxy.
- Check FTP behavior through an ALG or session helper: passive vs active mode, the advertised address, the data port range.

## Quick start

1. Click **Choose folder** and pick the folder to serve.
2. Leave **Control ports** at 2121 (no admin rights needed), or enter a list such as `21, 2121`.
3. Enter a **User name** and **Password**, or tick **Allow anonymous login**.
4. Pick **Access**: Read-only to hand out files, Write-only for a drop box, Read-write for both.
5. Click **Start**. The status line shows `Serving <folder> on TCP 0.0.0.0:2121 (read-only)`.
6. Point the client at this computer. **Client commands** shows ready-made examples for the chosen address and first port, such as `curl --user netops -T file.bin ftp://192.0.2.50:2121/`.
7. Watch **Activity** for connections, logins and transfers. Click **Stop** when done.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Choose folder | The root folder. Clients see it as `/` and cannot leave it. | Required |
| Listen on | All IPv4 interfaces, or one local address (IPv4 or IPv6) from the list. | All IPv4 interfaces |
| Control ports | One or more TCP ports, separated by commas or spaces. All listen together; if any port fails to bind, nothing starts. | 2121; up to 16 ports, 1 to 65535 |
| Access | Read-only: download and list. Write-only: upload new files and make folders, with no listing, download, overwrite, append, delete or rename. Read-write: everything. | Read-only |
| User name, Password | The login. The password is hashed in memory when the server starts and is never logged or saved. `anonymous` and `ftp` are reserved for anonymous login. | Empty |
| Allow anonymous login | Accept the user `anonymous` or `ftp` with any password (usually an email address). Anonymous sessions get the same Access setting. | Off |
| Passive ports | TCP range opened for PASV and EPSV data connections. Open it on any firewall in the path. | 50000-50100; ports 1024 and up |
| Passive address (NAT) | IPv4 address put in PASV replies instead of this computer's own, for clients that reach you through NAT or a port forward. EPSV replies carry only a port, so they are not affected. | Empty (use the address the client connected to) |
| Max upload (MB, 0 = none) | Largest upload accepted. A bigger upload is stopped, answered with 552 and discarded. | 0 (no limit) |
| Max sessions | Control connections at once. Extra clients get `421 Too many connections`. | 10; 1 to 200 |
| Idle timeout (s) | A control connection with no command for this long is closed with 421. Not applied while a transfer runs. | 300; 30 to 3600 |

You need a user name and password, anonymous login, or both. Settings are kept while the app runs (so you can switch tools while the server runs) but are not saved to disk.

Supported commands: USER, PASS, SYST, FEAT, OPTS UTF8, PWD, CWD, CDUP, TYPE (A and I), MODE S, STRU F, PASV, EPSV, PORT, EPRT, LIST, NLST, MLSD, MLST, SIZE, MDTM, RETR, STOR, APPE, REST (for RETR), DELE, MKD, RMD, RNFR, RNTO, ABOR, NOOP, ALLO, HELP and QUIT (plus the X variants XPWD, XCWD, XCUP, XMKD, XRMD). Anything else gets 502. AUTH TLS gets 502, so clients fall back to plain FTP or stop, depending on their settings.

## Reading the results

The status line shows the folder, the listening addresses and the access mode while running, then `Stopped.`

**Client commands** lists curl and `ftp` examples for the selected address (or the first non-loopback IPv4 when listening on all interfaces) and the first control port. curl asks for the password when you pass `--user`; leave `--user` out for anonymous.

**Activity**, newest first (the newest 1000 rows are kept):

- **Time**, **Client** (address and port of the control connection) and **User**.
- **Event**: `connect`, `login`, `login failed`, `download`, `upload`, `append`, `delete`, `mkdir`, `rmdir`, `rename`, `disconnect` or `warning`.
- **Path**: the path as the client sees it, starting at `/`.
- **Size** and **Duration** for transfers. Size updates about twice a second while a transfer runs.
- **Status**: `active`, `ok`, `failed` or `warning`, followed by the detail, for example `login failed (attempt 2 of 3)`, `upload over the 100 MB limit, discarded`, `data connection timed out` or the reason a session closed.

Refused requests (a download in write-only mode, an upload in read-only mode, a path outside the folder) are logged as failed rows. Warnings report security events: an active-mode request aimed at another host, a data connection from a different address than the control connection, and the session limit.

Worked example. A firewall at `192.0.2.20` backs up its config with user `netops`. The log shows `connect`, `login` (`logged in (write-only)`), `upload` `/fw01.conf` `48.2 KB` `0.1 s` `ok received`, then `disconnect` `client quit`. A second attempt with a wrong password shows `login failed`, and after the third failure the session is closed.

## What the results do and do not tell you

- `ok` on a download means every byte was written to the data connection; on an upload, every byte was received and the file was saved. FTP has no checksum; verify images with the [Hash Calculator](hash-calculator.md).
- Paths are resolved against the folder and checked after resolving symlinks. `..` above the root, backslashes, `:` (drive letters and Windows alternate data streams) and control characters are refused. A symlink that points outside the folder cannot be read, listed or appended to.
- Uploads (STOR) are received into a hidden temporary file and renamed into place when complete. A failed, aborted or oversized upload leaves any existing file untouched, and a link at the target name is replaced rather than written through. APPE writes to the existing file directly, so a failed append keeps what arrived.
- TYPE A is accepted, but files are sent and stored byte for byte with no line-ending conversion.
- REST works for downloads (resume). To resume an upload, use APPE.
- Active mode (PORT, EPRT) connects only back to the client's own address, and never to a port below 1024, which blocks FTP bounce attacks. Passive data connections are accepted only from the client's address; others are dropped and logged.
- Limits: control lines are capped at 1024 bytes (a longer line closes the session), three failed logins close a session with a one-second delay after each, data connections must open within 30 seconds and every data read or write times out after 30 seconds, and a listing shows at most 10,000 entries.
- PASV works on IPv4 only; IPv6 clients use EPSV, which every current client does by default.

## Online activity and privacy

The server listens only between **Start** and **Stop**, on the chosen address and control ports, plus one passive data port per transfer from the passive range. Active mode makes outbound connections only to the client that asked.

FTP sends user names, passwords and file contents in clear text. Anyone on the path can read and change them. Use it on lab or trusted networks only, use a password that is not used anywhere else, and stop the server when done. For an encrypted alternative, use [SFTP](sftp.md) against a device's SSH server.

The app does not save the settings, the password or the log. Uploaded files are written into your folder.

## Export and projects

The **Export** menu next to **Activity** exports the server settings (listening addresses, folder, access, login type, passive range; never the password) and the full activity log as HTML, PDF, Markdown or text, or adds it to a project. See [Export and redaction](../export-and-redaction.md).

## Platform notes

- Ports below 1024 (including 21) need admin or root rights on Linux and may be refused elsewhere. The app never needs to run as admin: when binding fails with a permission error, the panel offers **Use port 2121 (no admin needed)**. Point the client at that port, or forward 21 to 2121 on the host or firewall.
- On Linux you can grant only the low-port capability to the app binary (`sudo setcap cap_net_bind_service=+ep <path to app>`).
- The OS firewall must allow inbound TCP on the control ports and the passive range. Windows Defender Firewall and the macOS application firewall may prompt the first time; allow the app.
- Windows `ftp.exe` supports active mode only: run `ftp`, then `open <address> <port>`. The client's own firewall must allow the inbound data connection.
- Listings use the Unix `ls -l` format (and MLSD facts) on every OS, which all common clients parse. On Windows, permissions in the listing are shown as `rw-r--r--` (or `r--r--r--` for read-only files) because Windows has no Unix mode bits.

## Troubleshooting

**Error "set a user name and password, or allow anonymous login".** Enter a login or tick anonymous.

**Error "cannot bind TCP port 21: permission denied. Ports below 1024 need admin/root; use a high port such as 2121."** Click **Use port 2121 (no admin needed)**.

**Error "cannot bind TCP port N: already in use (another FTP server?)."** Another program holds the port. Stop it or pick another port.

**Error "cannot bind <address>: that address is not on this machine."** The selected address was removed (VPN down, DHCP change). Pick another from **Listen on**.

**Login works, then the listing or transfer hangs and fails with 425.** The data connection did not arrive. In passive mode, a firewall is blocking the passive range, or the client is behind NAT and needs **Passive address (NAT)**. In active mode, the client's firewall is blocking the inbound connection.

**Client gets `504 Active mode refused`.** The client asked the server to connect to a different address than its own (often a NAT or proxy rewriting PORT), or to a port below 1024. Use passive mode.

**Client gets `550 Listing is not allowed (write-only access)`.** Expected in Write-only mode. Some GUI clients list the folder after login and show this as an error; uploads still work.

**Client gets `552 Upload exceeds the N MB limit`.** Raise **Max upload** or set it to 0.

**Client reports "TLS not available" or refuses to connect.** The client requires FTPS. Allow plain FTP in its settings (FileZilla: Encryption "Only use plain FTP").

## Related tools

- [TFTP Server](tftp-server.md)
- [Syslog Server](syslog-server.md)
- [SFTP](sftp.md)
- [Hash Calculator](hash-calculator.md)
- [PCAP Inspector](pcap-inspector.md) (extracts files from captured FTP sessions)
