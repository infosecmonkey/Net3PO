# Wi-Fi Channel Planner

> See which 2.4, 5 and 6 GHz channels a regulatory domain allows at each width, with DFS and 6 GHz PSC channels marked, and check a list of AP channels for co-channel and overlapping APs.

**Sidebar group:** Wireless · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Pick channels and widths for a new deployment or a channel plan review.
- See which 80 or 160 MHz channels include DFS channels, and which avoid them.
- Put 6 GHz APs on PSC (preferred scanning) channels so clients find them.
- Check a list of AP channels from a controller or survey for co-channel and partly overlapping neighbors.

## Quick start

1. Pick the **Band**, the **Regulatory domain** and the **Width**.
2. Read the channel strip: each cell is a 20 MHz channel, the bars under it are the bonded channels at the chosen width. Hover a bar or a table row to highlight its 20 MHz channels.
3. To check a plan, type or paste AP channels under **Check AP channels**, one per line or comma: `36`, `36/80` or `AP-2F: 149/40`.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Band | 2.4, 5 or 6 GHz. | 5 GHz |
| Regulatory domain | FCC (US), ETSI (EU), UK (Ofcom), Japan (MIC). | FCC |
| Width | 20 or 40 MHz in 2.4 GHz; 20 to 160 MHz in 5 GHz; 20 to 320 MHz in 6 GHz. | 80 MHz |
| Hide channels not allowed | Leave out bonded channels the domain does not allow. | Off |
| Check AP channels | `channel` or `channel/width`, with an optional `label:` in front. In 2.4 GHz, `6/40+` or `6/40-` sets the secondary channel above or below. | Width 20 MHz when left out |

## Reading the results

- **Channel strip:** green cells are allowed, amber cells need DFS, striped cells are not allowed in the domain. A dot marks a 6 GHz PSC channel; a heavy border marks the recommended 20 MHz channels (1, 6, 11 in 2.4 GHz, non-DFS channels in 5 GHz, PSC channels in 6 GHz).
- **Bonded channels table:** center channel number (what most APs show for wide channels), center frequency, frequency range, the 20 MHz channels inside it (any can be the primary), and DFS or not allowed flags. In 6 GHz, 320 MHz channels come in two overlapping sets, 320-1 and 320-2.
- **Channel rules:** notes for channels with extra rules, such as the 5600 to 5650 MHz weather radar band, UNII-3 in Europe and UNII-4 in the US.
- **AP check:** each AP's frequency range and warnings (DFS, not allowed, non-PSC primary in 6 GHz, 40 MHz in 2.4 GHz). **Overlaps** lists pairs of APs that share spectrum: co-channel (same primary) or overlapping (different primaries on shared spectrum, which is worse because neither defers cleanly to the other).

## What the results do and do not tell you

- The tables are a planning aid. The country's current rules, the AP's country code and the vendor's firmware decide what an AP will use. Some vendors disable channels 120 to 128 or UNII-4 by default.
- 6 GHz power classes (LPI, Standard Power with AFC, VLP) are not modeled.
- The overlap check compares frequencies only. Whether two APs interfere depends on whether they hear each other: distance, walls and transmit power.

## Online activity and privacy

None.

## Export and projects

Export saves the bonded and 20 MHz channel tables, the AP check and the notes as HTML, PDF, Markdown or text, or adds them to a project.

## Platform notes

Works the same on macOS, Windows and Linux.

## Troubleshooting

- **"no 80 MHz channel contains 165 here":** channel 165 is only part of a wide channel with UNII-4 in the US. Use 20 MHz, or pick a channel inside a listed block.
- **"... is not a 20 MHz channel in this band":** check the band; 37 is a 6 GHz channel, 36 a 5 GHz channel.

## Related tools

[Wi-Fi Analyzer](wifi-analyzer.md) · [RF Link Budget](rf-link-budget.md) · [802.11 Rate Calculator](wifi-rates.md) · [802.11 Code Lookup](wifi-codes.md)
