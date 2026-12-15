# SFTP Server

> A temporary SFTP and SCP server so a firewall, switch or router can copy configs, captures and images to or from this computer.

**Sidebar group:** Servers · **Works offline:** yes on the local network (it listens only while you run it) · **Needs admin rights:** no; ports below 1024 need extra rights on Linux (see Platform notes)

## When to use it

- Back up a device configuration over SCP or SFTP, for example `copy running-config scp:` on Cisco IOS or `scp export configuration` on PAN-OS.
- Pull a packet capture or tech-support file off a device that can only push it with `scp`.
- Push a firmware image to a device that fetches it with `scp` or `sftp`.
- Give a colleague a quick, password-protected drop folder on the local network.

## Quick start

1. Click **Choose folder** and pick the folder to serve. Clients see it as `/`.
2. Set **Ports**. The default is 2222. Add 22 (for example `22, 2222`) if the device cannot use another port.
3. Choose **Access**: Read + write, Read-only (downloads) or Write-only (uploads, no listing).
4. Enter a **User name** and **Password**, or click **Generate** for a random 16-character password.
5. Click **Start**. The status line shows every address and port it listens on.
6. On the device, copy to or from this computer's IP with that user and password. **Client commands** lists ready-to-copy examples for the current settings.
7. Click **Stop** when done. Open sessions are closed.

The first time a client connects it shows the server's host key fingerprint. Compare it with **Host key (Ed25519)** in the panel before you accept it.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Choose folder | The root folder. Every path is confined to this folder and its subfolders. | Required |
| Ports | One or more TCP ports, separated by commas or spaces. All listen at the same time. | 2222; up to 8 ports, 1 to 65535 |
| Listen on | All interfaces (IPv4, plus IPv6 when available), or one local address. | All interfaces |
| Access | Read + write: upload, download, list, create folders, delete, rename. Read-only: download and list. Write-only: upload (including replacing a file), create folders and rename to a new name; no listing, download or delete. | Read + write |
| User name, Password | The one login clients use. The password is held in memory while the server runs; it is never saved or logged. | Required; up to 64 and 256 characters |
| Max file size (MB) | Largest upload accepted. SCP uploads over the limit are refused before any data is read; SFTP uploads fail when a write passes the limit. | 4096; 1 to 1048576 |
| Idle timeout (s) | Closes a session with no SSH traffic for this long. | 300; 10 to 86400 |
| Session limit (min) | Closes any session after this long, even if busy. 0 means no limit. | 60; 0 to 1440 |
| Max sessions | Connections allowed at once. Extra connections are closed at once and logged as `refused`. | 4; 1 to 64 |

**Host key (Ed25519).** Generated on first use and kept in the app data folder (`sftp-server/host_ed25519_key`, owner-only permissions on macOS and Linux), so clients see the same key every time. **Copy** copies the `SHA256:` fingerprint. **Regenerate** makes a new key (only while stopped); clients that saved the old key will warn that it changed until you remove the old entry (`ssh-keygen -R "[host]:port"` for OpenSSH).

**Client commands.** Examples for the first port in the list and the chosen address (or the first non-loopback IPv4 address with All interfaces): OpenSSH `scp` upload and download, `scp -O` to force the legacy SCP protocol, `sftp`, and an `ssh-keyscan` line that prints the server's fingerprint. When 22 is in the port list, Cisco IOS and PAN-OS lines are added too, since those devices connect to port 22.

## Reading the results

The status line shows the listening addresses, the access mode and the folder.

The activity table, newest first:

- **Time** and **Client** (address and port of the connection).
- **Event**: `connect`, `login` or `login failed`, `sftp upload`, `sftp download`, `scp upload`, `scp download`, `action` (folder created, file deleted or renamed), `denied` (a request refused, with the reason), `refused` (connection over the session limit), `disconnect`.
- **Detail**: the user name and method for logins, the file path (as the client sees it) for transfers.
- **Size**: bytes so far, updated a few times a second, then the final size.
- **Status**: `active`, `ok` with the duration and average rate, or `failed` with the reason. Disconnect rows show why the session ended (`closed`, `idle timeout`, `session time limit reached`, `server stopped`).

**Export** saves the table as tab-separated text, oldest first. **Clear** empties it. The table keeps the newest 1000 rows and is cleared on the next Start.

Worked example. Ports `22, 2222`, Read + write, user `backup`. A switch at `192.0.2.20` runs `copy running-config scp://backup@192.0.2.50/sw1.cfg`. The table shows `connect`, `login` (`user backup (password)`), `scp upload` `/sw1.cfg` growing to its size and `ok received in 0.4 s`, then `disconnect closed`. A mistyped password shows `login failed`; after three on one connection the server refuses further attempts on it.

## What the results do and do not tell you

- `ok` on an upload means every byte arrived and the file was saved under its final name. SSH protects the data in transit, but compare hashes with the [Hash Calculator](hash-calculator.md) for firmware.
- Paths with `..`, a backslash or a NUL are refused; so are names Windows treats as devices or drive letters (on Windows only). Every path is resolved and must stay inside the folder, so a symlink cannot lead out of it.
- Uploads go to a hidden temporary file beside the target and are renamed into place at the end. A failed or cancelled upload leaves any existing file untouched, and a link at the target name is replaced, not followed. SFTP resume or append writes to the existing file in place.
- SCP: single files only. `scp -r` and wildcards are refused with a clear message. Several files to one folder in one command work. `-p` times are accepted but not applied.
- SFTP: file times and permissions sent by clients are accepted but not applied. Symlinks cannot be created. Rename never replaces an existing name.
- Login is by password (or keyboard-interactive with a single password prompt). Public key login is not offered. There is no shell: other commands are refused.
- Write-only still answers `stat` for a known path, so a client can tell whether a name exists.

## Online activity and privacy

The server listens only between **Start** and **Stop**. Anyone who can reach the ports can try to log in; with the right password they get the access you chose, inside the chosen folder. Failed and successful logins are shown in the table with the user name tried; passwords never are.

The app stores only the host key in its data folder. Settings, the password and the activity log are not saved.

## Export and projects

**Export** writes the activity log to a text file you choose. There is no "Add to project" for this tool. Uploaded files are saved directly in the served folder.

## Platform notes

- Ports below 1024 (such as 22): Linux needs the low-port capability (`sudo setcap cap_net_bind_service=+ep <path to app>`). macOS allows them for normal users only with **All interfaces**, not on one chosen address. On any refusal the panel offers **Use port 2222 (no extra rights needed)**.
- Port 22 is often already taken by the OS SSH server (macOS **Remote Login**, Linux `sshd`, Windows **OpenSSH Server**). The error then says the port is in use; pick another port or stop that service.
- The OS firewall must allow inbound TCP on the ports. Windows Defender Firewall and the macOS application firewall may prompt the first time; allow the app.
- OpenSSH 9.0 and later `scp` uses the SFTP protocol unless you pass `-O`. Most network devices use the legacy SCP protocol. Both work here.

## Troubleshooting

**Error "choose a folder to serve".** No folder is set, or it no longer exists.

**Error "cannot listen on 0.0.0.0 port 22: permission denied ..."** See Platform notes, or click **Use port 2222**.

**Error "cannot listen on ... already in use."** Another SSH server holds the port. Pick another port.

**Client says "REMOTE HOST IDENTIFICATION HAS CHANGED".** You regenerated the host key, or another server used this address and port before. Check the fingerprint, then remove the old entry on the client.

**Client says "no matching host key type" or "no matching key exchange method".** The client is too old for Ed25519 or modern key exchange. Update the device software.

**`login failed` rows, then the client gives up.** Wrong user name or password. Both are case sensitive.

**`denied` with "uploads are off (read-only)" or "downloads are off (write-only)".** Change **Access** and restart.

**`denied` with "recursive copy (-r) is not supported".** Copy single files, or zip a folder first.

**`failed` with "file is larger than the ... limit".** Raise **Max file size** and restart.

**Nothing appears in the table and the client times out.** The connection is not reaching this computer: check the IP, the port, and the OS firewall.

## Related tools

- [TFTP Server](tftp-server.md)
- [Syslog Server](syslog-server.md)
- [SFTP](sftp.md) (the client)
- [Hash Calculator](hash-calculator.md)
