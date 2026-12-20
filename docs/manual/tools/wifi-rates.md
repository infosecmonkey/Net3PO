# 802.11 Rate Calculator

> PHY data rate for every MCS of Wi-Fi 4, 5, 6 and 7 by channel width, spatial streams and guard interval, how long a frame takes on air, and how much of a channel beacons use.

**Sidebar group:** Wireless · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Explain the link rate a client shows (for example 1201 Mbps is Wi-Fi 6, 80 MHz, 2 streams, MCS 11).
- Set expectations for throughput: what a client can get compared to the PHY rate.
- Show why legacy rates and too many SSIDs waste airtime, with numbers.

## Quick start

1. Pick the **Standard**, **Width**, **Spatial streams** and **Guard interval**.
2. Read the MCS table. Click a row to use that MCS in the airtime comparison.
3. Under **Frame airtime**, set a frame size and a legacy rate to compare.
4. Under **Beacon overhead**, enter the beacon size, lowest basic rate, interval, SSIDs per AP and the number of APs heard on the channel.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Standard | Wi-Fi 4 (802.11n), Wi-Fi 5 (802.11ac), Wi-Fi 6/6E (802.11ax), Wi-Fi 7 (802.11be). | Wi-Fi 6 |
| Width | 20 to 40 MHz (Wi-Fi 4), up to 160 MHz (Wi-Fi 5 and 6), up to 320 MHz (Wi-Fi 7). | 80 MHz |
| Spatial streams | 1 to 4 (Wi-Fi 4), 1 to 8 (others). | 2 |
| Guard interval | 0.8 or 0.4 us (Wi-Fi 4 and 5); 0.8, 1.6 or 3.2 us (Wi-Fi 6 and 7). | 0.8 us |
| Frame size | Bytes on air, MAC header to FCS. | 1500 |
| Legacy rate | 802.11b rate (1, 2, 5.5, 11) or 802.11a/g rate (6 to 54 Mbps). | 1 Mbps |
| 2.4 GHz | Adds the 6 us signal extension of 802.11g OFDM. | On |
| Beacon size, lowest basic rate, interval, SSIDs per AP, APs heard | Inputs for the beacon overhead estimate. Interval is in TU (1.024 ms). | 300 bytes, 1 Mbps, 100 TU, 4, 3 |

## Reading the results

- **MCS table:** modulation, coding rate, PHY rate in Mbps and typical TCP throughput (50 to 70 percent of the PHY rate for one client in good conditions). Combinations the 802.11ac standard leaves out (for example MCS 9 at 20 MHz with 1 or 2 streams) show "not valid". For Wi-Fi 4 the HT MCS index (0 to 31) is shown too.
- **Frame airtime:** time on air for one frame at the legacy rate and at the selected MCS, and how many times longer the legacy frame takes.
- **Beacon overhead:** airtime per beacon, beacons per second on the channel, and the share of channel time they take. Amber at 10 percent, red at 20 percent.

## What the results do and do not tell you

- PHY rates assume a full-width channel. With OFDMA, a client on a resource unit gets a share.
- Modern-rate airtime is an estimate (preamble length is approximated). Contention, ACKs, block ACKs and aggregation are not counted, so real overhead is higher than shown for small frames.

## Online activity and privacy

None.

## Export and projects

Export saves the MCS table, the airtime comparison and the beacon overhead as HTML, PDF, Markdown or text, or adds them to a project.

## Platform notes

Works the same on macOS, Windows and Linux.

## Troubleshooting

- **"that MCS is not valid ...":** pick another row; the selected MCS does not exist at this width and stream count.

## Related tools

[Wi-Fi Channel Planner](wifi-channels.md) · [RF Link Budget](rf-link-budget.md) · [802.11 Code Lookup](wifi-codes.md)
