# Certificate Expiry Watch

> Check a list of TLS endpoints, with STARTTLS for mail and FTP, and see which certificates expire soon, have an untrusted chain or a name that does not match.

**Sidebar group:** Systems · **Works offline:** no (it connects to each endpoint) · **Needs admin rights:** no

## When to use it

- A monthly check of every public certificate: web, VPN portal, mail, LDAPS.
- Before a change freeze, find what will expire during it.
- After a renewal, confirm every server behind the name serves the new certificate and the full chain.
- Catch an intermediate certificate that expires before the server certificate.

## Quick start

1. Type the endpoints, one per line, or pick a saved **Watch list**.
2. Set **Warn under** and **Fail under** (days).
3. Click **Check now**. Results arrive as each endpoint answers, worst first.
4. Click a row for the connection details and chain notes, or **Open in TLS Inspector** for the full handshake.
5. Type a **Name** and click **Save list** to keep the list. **Save CSV...** or **Export** keeps the results.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Endpoints | One per line. See the formats below. Text after ` #` is a label; lines starting with `#` are skipped; duplicates are dropped. | Up to 200 |
| Warn under (days) | Days left below which a certificate is WARN. | 30 |
| Fail under (days) | Days left below which it is FAIL. | 7 |
| Re-check while open | Runs the check again on a timer while this panel is open. | Off; 1, 6, 12 or 24 h |
| Watch list, Name | Saved lists: endpoints and thresholds. Saving under an existing name asks before replacing it. | |

Endpoint formats:

| Line | Checks |
|---|---|
| `www.example.com` | TLS on 443 |
| `vpn.example.com:10443` | TLS on 10443 |
| `[2001:db8::10]:443` | IPv6 address |
| `https://shop.example.com/login` | TLS on 443 (the path is ignored) |
| `ldaps://dc1.example.com` | TLS on 636 (also `imaps` 993, `pop3s` 995, `smtps` 465, `ftps` 990) |
| `smtp://mail.example.com` | STARTTLS on 25 (`submission://` is 587) |
| `imap://`, `pop3://`, `ftp://` | STARTTLS on 143, 110, 21 |
| `mail.example.com:587` | STARTTLS SMTP, picked by port (also 25, 143, 110, 21) |

## Reading the results

The tiles count **Fail**, **Warn** and **Pass**. Each row shows the endpoint (with a STARTTLS badge), days left, expiry date, the certificate's subject and issuer, and the result.

An endpoint is **FAIL** when the certificate has fewer days left than **Fail under** or has expired, the chain does not lead to a trusted root, the name does not match, the certificate is not valid yet, or the connection or handshake failed. It is **WARN** when it has fewer days than **Warn under**, or when an intermediate in the chain expires within the warn window. An intermediate that expires before the server certificate is noted either way: when it lapses, the chain breaks even though the server certificate is still valid.

Worked example: `vpn.example.com:10443 # SSL VPN` shows WARN, 21 days, with "expires in 21 days". The detail row shows the address connected to, TLS 1.3, chain trusted and name matching.

## What the results do and do not tell you

- Trust is checked against the bundled Mozilla root store, as in [TLS Inspector](tls-inspector.md). A certificate from a private CA shows "untrusted chain"; that is expected for internal services.
- Each endpoint is checked once, at the first address that answers. Servers behind a load balancer may serve different certificates; check them by IP in TLS Inspector with **Connect to IP**.
- Revocation (OCSP, CRL) is not checked.
- **Re-check while open** works only while this panel is open; nothing runs in the background and no system notification is sent.

## Online activity and privacy

Each endpoint gets one TCP connection and a TLS handshake (after the STARTTLS exchange where used). Up to 8 endpoints are checked at once, each with an 8 second timeout. Watch lists are stored in the app data folder (see [Privacy and data](../privacy.md)); results are not stored.

## Export and projects

**Export** writes the problems and a table of every endpoint as PDF, HTML, Markdown or text, and can add it to a project. **Save CSV...** writes one row per endpoint, worst first. See [Export and redaction](../export-and-redaction.md). Hosts selected in any tool can be added to the list with **Send To**.

## Troubleshooting

**"connect failed" or "no answer within 8 s".** The port is closed or filtered from here. Check it with [Port Scanner](port-scanner.md).

**A mail server shows "check failed" on port 25.** Many networks block outbound 25. Try 587 (`submission://`).

**"name does not match".** The certificate does not list the hostname used. Check the SANs in TLS Inspector.

## Related tools

- [TLS Inspector](tls-inspector.md) for one endpoint's full handshake, chain and cipher suites.
- [Cron and Timer Builder](cron-builder.md) to schedule a check on a server.
