# Obfuscator

> Replace IP addresses, hostnames, accounts, secrets, MAC addresses and serial numbers in pasted text before it goes to an AI assistant, a support ticket or an email, then put the real values back into the reply.

**Sidebar group:** Utilities · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- You want help from an AI assistant with a FortiGate config, a debug log or command output, without sending your addresses, device names, accounts or secrets.
- You are opening a vendor support case and need to attach output without customer details.
- You are emailing a colleague outside the organization and want to strip identifying details first.
- The assistant answered using the replaced values, and you want the answer with your real addresses and names before you act on it.

## Quick start

1. Open **Obfuscator** from the Utilities group.
2. Leave every category ticked, or untick what you want to keep readable.
3. Paste the text. The output updates as you type or change a setting; **Obfuscate** (or Ctrl or Cmd + Enter) runs it at once.
4. Read the highlighted output and the **Replacements** table. For anything missed, highlight it in the input or the output and click **Obfuscate selection** (see [Manual selections](#manual-selections)).
5. Click **Copy output** and paste it where you need it.
6. When the reply comes back, open **Restore**, paste the reply and click **Restore**.
7. Click **Copy** to take the reply with your real values.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| IP addresses | IPv4 and IPv6 addresses, with a `/prefix`, a `:port`, a `%zone`, in quotes or brackets. Masks such as `255.255.255.0`, loopback and multicast are kept. | On |
| Hostnames and domains | Domain names, plus device names from `set hostname`, `hostname`, `host=`, `hostname=` and FortiOS `devname=` fields, Junos `set system host-name`, PAN-OS `set deviceconfig system hostname`, `sysname` and `Hostname:` lines. A device name is then replaced everywhere it appears, for example in the CLI prompt. | On |
| Email addresses | Each address becomes `[USER-n]@[HOST-n]`, with the domain sharing its host token. | On |
| Usernames | `user=` style fields, `DOMAIN\user`, `set username`, Cisco `username x privilege ...`, Junos `set system login user x`, PAN-OS `set mgt-config users x`, and the account names under FortiOS `config system admin`, `config user local` and `config system snmp user`, plus `config user group` members. `admin` and `root` are kept. | On |
| Passwords, keys and tokens | FortiOS: every `set <name> ENC <value>`, plus `set password`, `passwd`, `psksecret`, `secret`, `secondary-secret`, `auth-pwd`, `priv-pwd`, `community` and `private-key`. Cisco IOS, ASA and FTD: `enable secret` and `enable password`, `username ... secret` or `password` (with `privilege` or `algorithm-type`), line `password 7`, `snmp-server community`, SNMPv3 `auth` and `priv` passwords, `key-string`, `key 7`, `pre-shared-key` (keyring, ASA and IKEv2 forms), `crypto isakmp key`, `tacacs-server` and `radius-server` keys, OSPF and NTP keys. PAN-OS: `<phash>`, `<key>`, `<password>`, `<secret>` and other secret XML elements, and `set ... secret`, `phash` or `pre-shared-key key` lines. Junos: `$9$`, `$1$`, `$5$` and `$6$` values, `encrypted-password`, `snmp community`. Generic fields: any name with a secret word as a part, such as `password`, `passwd`, `pwd`, `pass`, `secret`, `token`, `key`, `api_key`, `credentials`, `auth` or `session_id`, followed by `=`, `:` or `=>`: `DB_PASSWORD=`, `AWS_SECRET_ACCESS_KEY=`, `bind_password:`, `X-API-Key:`, `"client_secret": "..."`, `clientSecret`, `--password=`, also after `export`. Quotes around the value are kept, so JSON still parses. Names that describe a secret rather than hold one are kept (`password_policy`, `primary_key_column`, `token_url`, `client_id`), as are values such as `true`, `none` or `${VAR}`. Credentials in URLs (`postgres://user:password@host`, `redis://:password@host`, `https://oauth2:token@host`). Command lines: `curl -u user:password`, `mysql -pPASSWORD`, `sshpass -p`, `docker login -u user -p password`, `--password value`, `Authorization: Basic` and `Bearer` headers. Token formats anywhere in the text: AWS, GitHub, GitLab, Slack (tokens and webhook URLs), Discord webhooks, Stripe, Google API, SendGrid, HashiCorp Vault, OpenAI, Anthropic, npm and JWTs. Private key blocks are removed. Type numbers such as `7` or `ENC` stay so the line still reads. | On |
| MAC addresses | `00:11:22:33:44:55`, `00-11-22-33-44-55` and `0011.2233.4455`. Broadcast and multicast MACs are kept. | On |
| Serial numbers | Fortinet serial numbers (FortiGate, FortiAP, FortiSwitch and others) and `Serial-Number:` or `serial=` fields. | On |
| Certificates | Removes PEM certificate blocks, which name the organization. | On |
| PII (cards, SSNs, phones) | Payment card numbers that pass the Luhn check (13 to 19 digits, spaces or dashes allowed), US social security numbers (`ddd-dd-dddd`) and phone numbers such as `+1-555-010-0235`, `(555) 010-0235` and `+44 20 7946 0958`. Each becomes `[PII-n]`. Dates, times, versions, ports, IPs and MACs are left alone. Report export does not use this category. | On |
| Addresses | **Fake addresses that keep subnets and vendors**, or **Numbered tokens** (`[IP-1]`, `[MAC-1]`). | Fake addresses |
| Selection type | The type a manual selection is replaced as: **Password or secret**, **Hostname**, **Username**, **IP address** or **Other** (`[CUSTOM-n]`). | Password or secret |
| Rules | One per line: `find` gives a numbered `[CUSTOM-n]` token, `find => replacement` uses your replacement, `re:regex => replacement` matches a regular expression. Use it for customer, site and project names. | Empty |
| Keep (never replace) | One per line: a domain (covers its subdomains), an IPv4 address, a CIDR range, or any exact value (a detected secret or name). | Empty |
| Put secrets back too | On the Restore tab: also restore `[SECRET-n]` tokens. Leave it off when the restored text goes into a ticket. | Off |

Your categories, rules and exclusions are remembered on this computer. Manual selections are not.

### Manual selections

Highlight any text in the input or in the output, then:

- Click **Obfuscate selection** to replace every exact occurrence (case-sensitive) with a token of the chosen type. A value already replaced by the built-in patterns keeps the same token, so `password=hunter2` and a selected `hunter2` both become `[SECRET-1]`.
- Click **Never obfuscate** to keep a value the built-in patterns replaced but should not have. Select the whole value, for example the full community name.
- Or right-click the selection and pick a type or **Never obfuscate**, or press Ctrl or Cmd + Shift + O to use the current type.

The selections are listed under the input with a remove button each, and the output updates right away. They are kept in memory for this session only and are cleared by **New session**, **Clear all** or by quitting the app. They are written to disk only with **Keep results between sessions** on (see below), and selections marked as a password or secret never are.

## Reading the results

The output shows every replacement highlighted by type: IPs blue, hosts green, users purple, secrets red, MACs amber, serials pink, PII orange and rule matches light green. The line above it counts the replacements by type, plus any private keys and certificates removed.

The **Replacements** table lists each distinct original value, what replaced it and how often it appeared in this paste. Secrets are masked until you tick **Show secrets**.

### Fake addresses

With **Fake addresses that keep subnets and vendors**, an assistant can still reason about routing, policies and ARP tables:

- Private addresses stay private and public addresses stay public.
- Two addresses in the same /8, /16 or /24 stay in the same fake /8, /16 or /24.
- The last octet is kept, and `0` and `255` are kept in the middle octets. `10.20.30.0/24`, its gateway `.1` and `10.20.0.0/16` still read as a network, a gateway and a supernet.
- In subnets where only zeros or 255s could change, such as `10.0.0.x` and `192.168.0.x`, the last octet is changed instead (`.0` and `.255` stay).
- IPv6 works per 16-bit group: the /48 and /64 structure is kept, as are zero groups and link-local and unique-local prefixes.
- MAC addresses keep their vendor prefix (OUI), notation and letter case.
- Documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) are replaced within their documentation range: only the host part changes. An address whose host part is only `0` and `1` groups, such as `2001:db8::1`, stays as it is.

Example, with documentation-style values:

```text
set ip 10.20.30.1 255.255.255.0      ->  set ip 10.84.158.1 255.255.255.0
set gateway 10.20.30.254             ->  set gateway 10.84.158.254
set password ENC SH2xyz...           ->  set password ENC [SECRET-1]
set macaddr 00:09:0f:aa:bb:cc        ->  set macaddr 00:09:0f:9d:06:8e
```

Subnets that do not end on an octet boundary (a /20, a /27) keep their host part but not their exact boundary.

### Sessions

A session holds a random key, the mapping from original values to replacements, the pasted text and your manual selections. Every paste in the same session reuses it, so a config pasted now and a log pasted later use the same fakes and tokens. The header shows how many values the session has mapped. **New session** discards the mapping and the key, after asking, and keeps the pasted text. **Clear all** discards everything: the pasted text, the output, the reply, the restored text, the selections, the mapping and the key, so earlier output can no longer be restored (it asks first when values are mapped). The category checkboxes, rules and exclusions stay.

With **Keep results between sessions** on in [Settings](settings.md#results), the session is saved so a reply can still be restored after a restart: the key, the mapping, the selections and the reply text. Secrets are not saved: a password or token keeps its `[SECRET-n]` entry so numbering continues, but its original value is dropped, so after a restart Restore leaves that token as it is. The pasted text, the output and the restored text are never saved.

### Restore

Restore finds this session's tokens and fake addresses in the reply, wherever and however the reply writes them (a fake address with a `/24` after it, a MAC in another notation), and puts the original values back in one pass. Tokens the session never produced, such as an `[IP-9]` the assistant made up, are left as they are and listed. Fixed replacements from your rules are restored as whole words.

## What the results do and do not tell you

- Detection uses patterns and context (a `password=` field, a FortiOS section). It cannot know every internal name, ticket number or customer name. Always read the output and add rules for anything left.
- Object names in configs (interface aliases, address objects, tunnel names, comments) are not replaced unless a rule matches them, because the config needs them to make sense.
- Fake addresses are a keyed pseudonym, not encryption. They hide the real values from the reader, but the structure (which hosts share a subnet, the last octet) stays visible on purpose.
- Pasting already-obfuscated text into the same session replaces the fakes a second time. Paste original text.
- Text is limited to 5 MB. Output over 1 MB is shown without highlighting.

## Online activity and privacy

Nothing leaves this computer. The session mapping, the key, the pasted text and your manual selections are kept in memory. They survive switching tools and are cleared when you quit the app, start a new session or click **Clear all**. The checkbox settings, rules and exclusions are saved, in the app data folder. The mapping (without secret values), the key, non-secret selections and the reply are saved only when **Keep results between sessions** is on; the pasted text never is.

## Export and projects

The Obfuscator has no export. Copy the output instead. To redact a tool's report, use **Export > Redacted...**, described in [Export and redaction](../export-and-redaction.md).

## Platform notes

Works the same on macOS, Windows and Linux.

## Troubleshooting

**"the text is larger than 5 MB".** Split the text and obfuscate it in parts in the same session.

**"the session holds too many values".** Start a new session.

**"rule n is not a valid regular expression".** Fix or remove that `re:` line in Rules.

**Restore changed nothing.** The reply was obfuscated in an earlier session, or the app was restarted since without **Keep results between sessions** on. Restore only works with the current session.

**A name or password was not replaced.** Highlight it and click **Obfuscate selection**, or add a saved rule such as `Acme Widgets => Customer`.

**Something was replaced that should stay.** Highlight the whole value and click **Never obfuscate**, or add it to Keep.

## Related tools

- [Export and redaction](../export-and-redaction.md), the same engine for tool reports.
- [IOC Extractor](ioc-extractor.md) to list the indicators in a text.
- [Config Diff](config-diff.md) to compare configs before sharing them.
