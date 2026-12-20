# Wi-Fi Site Survey

> Walk a floor plan, click where you stand to take a scan, and see signal, SNR, noise, AP count, co-channel, roaming overlap and link rate as heatmaps.

**Sidebar group:** Wireless · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Check coverage of a floor against a design target such as -67 dBm for voice.
- Find dead spots, areas with too few APs to roam between, and areas where too many APs share a channel.
- Record a before and after survey when you move or add APs, and hand the report over.

## Quick start

1. Click **Open floor plan** and pick a picture of the floor (PNG, JPEG, GIF, WebP or BMP). Export a PDF plan to PNG first. No plan? Enter a width and depth and click **Blank plan**.
2. **Set scale:** click two points a known distance apart (a doorway, a wall, a grid square), enter the distance in metres or feet and click **Set scale**.
3. Walk to a spot, click it on the plan and stay still while the scan runs (a few seconds). Repeat every few metres, along corridors and inside rooms.
4. Pick a **Heatmap**, an **SSID** and a **Band** to see that view. **Save survey** keeps the plan and points in one `.n3survey` file you can open later.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Click to | **Scan here** adds a point, **Set scale** picks the two scale points, **Delete point** removes the nearest point. | Scan here |
| Scans per point | Scan 2 or 3 times at each spot and average the signal per BSSID. Steadier numbers, slower walk. | 1 |
| Heatmap | Signal, SNR, Noise floor, APs heard, Co-channel APs, Second AP or Link rate (see below). | Signal |
| SSID | Only count APs broadcasting this network name. | All networks |
| Band | Only count APs on this band. | All |
| Requirement | The value a spot must meet. Changes with the heatmap. | -67 dBm for signal |
| Fill radius | How far from a point the heatmap fills. Areas farther from every point stay blank. | 8 m (15% of the plan without a scale) |
| Opacity, Points, Estimated APs | How the plan is drawn. | 60%, points on, APs off |
| Notes | Building, floor, adapter used. Saved with the survey and added to the report. | Empty |

## Reading the results

| Heatmap | What each spot shows | Default requirement |
|---|---|---|
| Signal | Strongest matching AP, dBm. | -67 dBm or better |
| SNR | Strongest matching AP above the noise floor, dB. | 25 dB or better |
| Noise floor | Noise the adapter reports, dBm (macOS only). | -85 dBm or lower |
| APs heard | Matching APs at -75 dBm or better. | 2 or more |
| Co-channel APs | Other APs at -85 dBm or better on the strongest AP's channels. SSIDs on the same radio are not counted. | 1 or fewer |
| Second AP | Second strongest matching AP, for roaming overlap. | -75 dBm or better |
| Link rate | Transmit rate of this computer's connection. | 100 Mbps or more |

- Colours run from red (worst) through yellow to green (best) on a fixed scale for each heatmap, so two surveys compare directly. The legend is drawn on the plan with the requirement marked.
- **Meets requirement** is the share of the filled area that meets the requirement.
- **Estimated APs** puts each BSSID at the signal-weighted centre of the three points where it was loudest. It is a hint for finding an AP, not a location: walls and antenna patterns pull it off.

## What the results do and do not tell you

- Between points the heatmap is interpolated (inverse distance weighting). It does not know about walls, so take points on both sides of a wall instead of trusting the colour across it.
- Values are what this computer's adapter hears. Laptop antennas usually hear less than a phone held the same way, and much less than a dedicated survey adapter, so leave margin.
- This is a passive survey: it listens to beacons only. It does not measure throughput, and it does not predict coverage for APs that are not installed yet.

## Online activity and privacy

None. Each point runs the same local Wi-Fi scan as the [Wi-Fi Analyzer](wifi-analyzer.md). The survey stays in memory until you save it; switching tools keeps it. Location access on macOS and Windows is only the OS rule for seeing Wi-Fi names; Net3PO never reads or stores your location.

## Export and projects

Export saves a report with the summary (plan size, requirement, area meeting it), the access points heard and every point, as HTML, PDF, Markdown or text, or adds it to a project. With **Include graphs** on, the current heatmap (plan, colours, points and legend) is added as a picture. **Save graph** saves the heatmap alone as PNG. Redacted copies leave the heatmap out.

## Platform notes

- **macOS:** without Location Services access, scans have no SSIDs or BSSIDs. Signal heatmaps still work; SSID filters, estimated APs and co-channel counts need access. Click **Allow location** when the notice appears.
- **Windows:** needs location access for scan results (Settings > Privacy & security > Location). Noise is not reported, so SNR assumes a -95 dBm floor.
- **Linux:** signal comes from NetworkManager as a percentage converted to approximate dBm, and noise is not reported.

## Related tools

[Wi-Fi Analyzer](wifi-analyzer.md) · [Wi-Fi Channel Planner](wifi-channels.md) · [RF Link Budget](rf-link-budget.md)
