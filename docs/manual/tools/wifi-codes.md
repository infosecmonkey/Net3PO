# 802.11 Code Lookup

> Decode 802.11 reason codes (deauthentication, disassociation) and status codes (authentication, association), EAP method types, TLS alerts seen inside EAP-TLS and PEAP, and Microsoft NPS reason codes, with the usual cause.

**Sidebar group:** Wireless · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- A controller log or packet capture shows "reason 15" or "status 77" and you need to know what it means.
- An EAP-TLS or PEAP authentication fails with a TLS alert and you need to know which side rejected which certificate.
- NPS logs event 6273 with a reason code.

## Quick start

1. Type a number or words in the search box: `15`, `reason 15`, `status 0x4d`, `tls 48`, `pmkid`, `certificate`.
2. Narrow the list with the type buttons, or leave **All**.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Search | A code in decimal or hex (`0x0f`), optionally after `reason`, `status`, `eap`, `tls` or `nps`, or words to find in the meaning and hint. | Empty lists everything |
| Type | All, 802.11 reason, 802.11 status, EAP type, TLS alert, NPS reason. | All |

## Reading the results

Each row shows the type, the code, the meaning from the standard or vendor document and, for common codes, the usual cause in practice. Examples:

- Reason 15, 4-way handshake timeout: usually a wrong pre-shared key, or lost frames during the handshake.
- Status 30, association rejected temporarily: normal with PMF while the AP checks the old association.
- TLS alert 48, unknown_ca: the sender does not trust the CA of the other side's certificate. If the client sent it, the client does not trust the RADIUS server certificate.

## What the results do and do not tell you

- Reason and status codes are from IEEE 802.11-2020 tables 9-49 and 9-50. Vendors log their own codes and messages on top; the controller log usually has more detail.
- The usual causes are the common ones, not the only ones.

## Online activity and privacy

None.

## Export and projects

Export saves the listed codes as HTML, PDF, Markdown or text, or adds them to a project.

## Platform notes

Works the same on macOS, Windows and Linux.

## Troubleshooting

- **No match for a vendor code:** vendor-specific codes are not in this table. Search the vendor's documentation.

## Related tools

[Wi-Fi Channel Planner](wifi-channels.md) · [PCAP Inspector](pcap-inspector.md) · [802.11 Rate Calculator](wifi-rates.md)
