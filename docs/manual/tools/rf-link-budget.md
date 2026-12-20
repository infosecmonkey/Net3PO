# RF Link Budget

> Work out EIRP, free-space path loss, received signal, fade margin, SNR and Fresnel zone clearance for a point-to-point bridge or an AP through walls, and convert dBm, mW, W, dBi and dBd.

**Sidebar group:** Wireless · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Check that an outdoor bridge has enough fade margin before ordering antennas.
- Estimate signal at a desk from an AP a few walls away.
- Find how high a link has to clear trees or roofs (Fresnel zone).
- Convert a data sheet value between dBm and mW, or antenna gain between dBd and dBi.

## Quick start

1. Enter the transmitter power, cable loss and antenna gain.
2. Enter the frequency (or pick a preset) and the distance.
3. Add walls or obstacles from the list, or type other losses in dB.
4. Enter the receiver's antenna gain, cable loss, sensitivity and the noise floor.
5. Read the results on the right; they update as you type.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Power | Transmitter output power at the radio. | 20 dBm |
| Cable loss | Loss in cables and connectors at each end. | 0 dB |
| Antenna gain | Gain of each antenna in dBi. | 3 dBi |
| Frequency | Center frequency in MHz. Presets for common channels. | 5180 MHz |
| Distance and unit | Path length in m, km, ft or mi. | 30 m |
| Add obstacle | Adds a typical loss for a wall or obstacle at the current band. Add the same one again to count it twice, or edit the count. | |
| Other loss | Extra loss in dB: foliage, rain, a margin you want to hold back. | 0 dB |
| Sensitivity | Received level the radio needs for the rate you want, from its data sheet. | -82 dBm |
| Noise floor | Noise at the receiver. | -92 dBm |

## Reading the results

- **EIRP:** power leaving the antenna, power minus cable loss plus antenna gain. Compare with the legal limit for the band and country.
- **Free-space loss:** 20 log10(distance in m) + 20 log10(frequency in MHz) - 27.55.
- **Received level:** EIRP minus path and obstacle losses, plus receive gain, minus receive cable loss.
- **Fade margin:** received level minus sensitivity. Green at 10 dB or more, amber under 10 dB, red below 0.
- **SNR:** received level minus the noise floor.
- **Fresnel zone:** radius of the first Fresnel zone at the midpoint. Keep at least 60 percent of it clear of obstacles.
- **Range at 0 dB margin:** the distance where the margin would run out with the same losses.

The **Unit converter** shows a power in dBm, mW, W and dBW, or an antenna gain in dBi and dBd (dBi = dBd + 2.15).

## What the results do and do not tell you

- Free space plus listed losses is a best case. Multipath, interference and the real wall materials change the result. Obstacle losses are typical values; survey to confirm.
- Outdoor links also need line of sight and Fresnel clearance; plan 10 to 20 dB of fade margin.

## Online activity and privacy

None.

## Export and projects

Export saves the inputs and results as HTML, PDF, Markdown or text, or adds them to a project.

## Platform notes

Works the same on macOS, Windows and Linux.

## Troubleshooting

- **"Distance must be between ...":** enter a distance above 0.
- **"power must be above 0":** mW and W cannot be 0 or negative; use dBm for very small values.

## Related tools

[Wi-Fi Channel Planner](wifi-channels.md) · [802.11 Rate Calculator](wifi-rates.md)
