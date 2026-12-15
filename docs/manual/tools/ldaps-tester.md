# LDAPS Tester

> Check an LDAPS or LDAP + StartTLS server one step at a time: trust anchors, TCP, TLS and certificate, bind, then an optional WhoAmI and test search. Each failure says which step broke and why.

**Sidebar group:** Analysis · **Works offline:** no (connects to the server you enter, only when you click **Run test**) · **Needs admin rights:** no

## When to use it

- A FortiGate, VPN, NAC or application LDAP server object fails with LDAPS and you need to know whether it is the firewall, the certificate or the credentials.
- A domain controller was just given a certificate and you want to confirm LDAPS on 636 works before pointing devices at it.
- A service account stopped binding and you want the Active Directory reason (wrong password, locked out, expired) instead of "invalid credentials".
- You need to see which CA certificate a device must trust to talk to the DC.

## Quick start

1. Open **LDAPS Tester** from the Analysis group.
2. Enter the **Host**: the DC's name or IP address. Port 636 is used unless you type another; with **StartTLS** it is 389.
3. Under **Trust**, click **Add certificate...** and pick the issuing or root CA certificate (PEM, CER/DER, or a PKCS#12 `.p12`/`.pfx`). With no certificate loaded, the OS trust store is used.
4. Under **Bind**, enter the **Bind DN or UPN** and **Password**, or tick **Anonymous bind**.
5. Click **Run test** (or press Enter, or Ctrl/Cmd + Enter).
6. Read the steps in the log. The last line is `RESULT: SUCCESS` or `RESULT: FAILED`.
7. Use **Copy log** for a ticket, or **Export** to save a report or add it to a project.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Host | Server to test. | Hostname, IPv4 or IPv6 address. Not a URL. |
| Port | TCP port. | 636, or 389 with StartTLS. 1 to 65535. Use 3269 for the AD global catalog over TLS. |
| StartTLS | Connect with plain LDAP and upgrade with the StartTLS extended operation. | Off (LDAPS). |
| TLS name (optional) | Name the certificate is checked against, and sent as SNI. Use it when you connect by IP. | The Host value. |
| Add certificate... | Certificates to trust. Repeat for several files. A file that cannot be a trust anchor is still used for pinning: if the server's certificate is byte-for-byte one you loaded, it is trusted. | `.pem`, `.crt`, `.cer`, `.der`, `.p12`, `.pfx`. Up to 20 files of 1 MB each. |
| Format | Force the file format instead of detecting it. | Detect, PEM, DER, PKCS#12. |
| PKCS#12 password | Shown when a `.p12` or `.pfx` is loaded. An empty password is tried first. | Not saved. |
| Also trust the OS trust store | Use the OS store as well as the loaded certificates. | Off. Always on when no certificate is loaded. |
| Skip verification | Accept any certificate. The chain and what would have failed are still shown. | Off. |
| Anonymous bind | Bind with no DN and no password. | Off. |
| Bind DN or UPN | Account to bind as, for example `svc_ldap@corp.example` or `cn=svc,ou=Service,dc=corp,dc=example`. | |
| Password | Bind password. | Kept in memory only, never saved. |
| Allow empty password | Send a bind with a DN and no password. Servers treat that as an unauthenticated bind and report success without checking anything, so it is refused unless ticked. | Off. |
| WhoAmI | After the bind, ask the server which identity it sees (RFC 4532). | On. |
| Test search | After the bind, run one search. | Off. |
| Base DN, Filter, Scope, Attributes, Limit | The search. Attributes are separated by commas or spaces; empty means all. | Filter `(objectClass=*)` when empty. Scope Subtree. Limit 5, at most 500. |
| Timeout (s) | Per step: resolve, connect, TLS, bind, search. | 10. 1 to 120. |

The form, except passwords, is remembered between launches, including the loaded certificate paths. **Clear all** (next to **Run test**) empties the form, the certificate list, both passwords and the log, and forgets the saved form.

## Reading the results

Each numbered step starts with a bold heading. **OK** lines are green, **WARN** amber, **FAIL** red; indented grey lines are certificate or entry details.

1. **Loading trust anchors.** Each loaded file with its format and certificate count, and each certificate's subject, issuer, validity, SANs, type and SHA-256 fingerprint. "System trust store: N root certificates" when the OS store is used.
2. **TCP connection.** What the name resolves to and how long the connect took. A failure here is a routing, firewall or wrong-port problem, not TLS.
3. **TLS handshake (or StartTLS negotiation) and certificate check.** The chain the server presented, then one of:
   - "certificate chain trusted and valid for <name>"
   - "server certificate exactly matches a loaded certificate (pinned)", with what full validation would have said
   - "certificate accepted only because verification is skipped", with what normal validation would have said
   - a failure with a hint: the chain does not lead to a loaded CA (and who issued the top of the chain), the certificate is not issued for that name (and the names it is valid for), or it has expired or is not valid yet
4. **Bind.** Success with the time taken, or the LDAP result code and message. For Active Directory the "data XXX" code is decoded: 525 user not found, 52e wrong password, 530 not permitted at this time, 531 not permitted from this workstation, 532 password expired, 533 account disabled, 701 account expired, 773 must reset password, 775 locked out.
5. **WhoAmI.** The authorization identity, for example `u:CORP\svc_ldap`.
6. **Test search.** The entry count, then each DN with its attributes. Binary attributes show only a value count.

## What the results do and do not tell you

- Only simple binds are tested. SASL (Kerberos, NTLM) binds are not.
- Revocation (CRL, OCSP) is not checked.
- A successful anonymous bind only proves the server allows anonymous binds; it says nothing about an account.
- Server text is bounded: values over 1,000 characters are cut, at most 50 values are shown per attribute, and never more entries than the limit, even if the server ignores it.

## Online activity and privacy

**Run test** resolves the host, opens one TCP connection, runs TLS (or StartTLS), binds and runs the optional WhoAmI and search, then unbinds. Nothing is sent until you click. Passwords are never written to disk and are not part of the log or reports. The form is saved in the app data folder (`ldaps_settings`).

## Export and projects

With **Keep results between sessions** on in [Settings](settings.md#results), the last log (newest 500 lines) and its result are saved and come back at the next launch.

**Export** offers HTML, PDF, Markdown, Plain text, **Redacted...** and **Add to project**. The report holds the target, mode, bind identity, start time and result, and the full log. **Copy log** copies the same log as plain text. See [Export and redaction](../export-and-redaction.md).

## Platform notes

The OS trust store is read on each platform: the macOS keychains, the Windows certificate store, and the system CA bundle on Linux. Everything else is the same everywhere.

## Troubleshooting

**"could not open a TCP connection".** Nothing answered on that port: check the address, port, routing and firewalls between this computer and the server.

**"the server never presented a certificate".** The port is open but does not speak TLS. On 389 turn on StartTLS; on Active Directory, LDAPS on 636 only works once the DC has a server certificate.

**"certificate verification failed: invalid peer certificate: UnknownIssuer".** Load the issuing or root CA certificate, or the server's exact certificate to pin it.

**"... NotValidForName".** Connect with one of the names listed in the hint, or keep the IP and set **TLS name**.

**"empty password: the server would accept this as an unauthenticated bind".** Enter the password, or tick **Allow empty password** if you really mean it.

**"the PKCS#12 file is password protected; enter its password".** Fill in **PKCS#12 password**.

**"bind rejected: rc=49 invalidCredentials".** See the Active Directory reason after the arrow.

## Related tools

- [TLS Inspector](tls-inspector.md) for general TLS endpoints and offline certificate decoding.
- [Certificate Converter](cert-converter.md) to turn a CA export into PEM for a device.
- [Port Scanner](port-scanner.md) to check 389, 636, 3268 and 3269 at once.
