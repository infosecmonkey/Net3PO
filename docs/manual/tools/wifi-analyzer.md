# Wi-Fi Analyzer

> Live scan of nearby access points: signal over time, a channel graph per band, and what each beacon advertises (channel width, security, Wi-Fi generation, client load, roaming features).

**Sidebar group:** Wireless · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- See which APs and SSIDs are around, how strong they are and which channels they use.
- Find co-channel and overlapping neighbors before you pick channels.
- Walk a floor with a laptop and watch the signal of your own APs change.
- Check what an AP advertises: WPA3 or transition mode, PMF, 802.11k/v/r, real channel width, lowest basic rate, clients and channel utilization.

## Quick start

1. Click **Start scanning**. A scan runs every few seconds until you click **Stop**.
2. On macOS, click **Allow location** the first time (see Platform notes).
3. Click a row for its details. Tick the box at the start of a row to pin it to the signal chart.
4. In the channel graph, pick a band. **Check in Channel Planner** sends the APs heard on that band to the [Wi-Fi Channel Planner](wifi-channels.md) overlap check.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Every | Time between scans. | 5 s |
| Band | Show all bands or one. | All |
| Filter | Match SSID, BSSID, vendor or an exact channel number. | Empty |
| Keep APs no longer heard | Keep APs that dropped out of the scan, dimmed, for up to 10 minutes. | On |

## Reading the results

- **Connected:** the network this computer uses, with signal, channel, SNR and transmit rate where the OS reports them.
- **Channel graph:** each AP is a shape across the channels it occupies; the height is its signal. Wide shapes are 40, 80, 160 or 320 MHz channels. Dashed shapes are APs no longer heard.
- **Signal over time:** the five strongest APs, or the ones you pinned. The dashed line is -67 dBm, a common design target for voice and video.
- **Table:** signal (green at -67 dBm or better, amber to -75, red below), primary channel, width, security, generation, max PHY rate from the advertised streams and width, clients and channel utilization from the BSS Load element, and when it was last heard. Click a column header to sort.
- **Details:** decoded security (AKM suites, ciphers, PMF), streams and max rate, lowest basic rate, BSS load, roaming features, country, beacon interval, WPS, and the list of information elements in the beacon.
- **Vendor** comes from the MAC vendor database. "virtual" marks a locally administered BSSID, which APs use for extra SSIDs.

## What the results do and do not tell you

- The scan only listens to beacons and probe responses your adapter hears. It does not send anything to the APs or join any network.
- Signal values are what this adapter measures at this spot; another device or position gives different numbers.
- Max rate is the top PHY rate the AP advertises, not the throughput a client will get.
- Clients and utilization appear only for APs that send the BSS Load element.
- Scanning makes the adapter visit other channels, which can briefly slow your own connection. Use a longer interval on a busy link.

## Online activity and privacy

None. Results stay in memory and are cleared when you close the panel or click **Clear**. Location access on macOS and Windows is only the OS rule for seeing Wi-Fi names; Net3PO never reads or stores your location.

## Export and projects

Export saves the connected link and the AP table as HTML, PDF, Markdown or text, or adds them to a project. With **Include graphs** on, the channel graph and signal history are added as pictures; **Save graph** saves either one as PNG or SVG.

## Platform notes

- **macOS:** uses CoreWLAN. Since macOS 14, network names, BSSIDs and beacon contents are hidden from apps without Location Services access; signal and channel still show. Click **Allow location**, or turn on Net3PO in System Settings > Privacy & Security > Location Services.
- **Windows:** uses the Native Wifi API. Windows 11 needs location access for scan results: Settings > Privacy & security > Location, turn on Location services and Let desktop apps access your location. Results are what Windows has cached; a fresh scan is requested each time.
- **Linux:** uses NetworkManager (`nmcli`). Signal is a percentage converted to an approximate dBm (shown with ~). Security comes from NetworkManager, and beacon details such as load and roaming features are not available.

## Troubleshooting

- **No names or BSSIDs on macOS:** location access is off; see Platform notes. When running a development build from a terminal, macOS may not show the prompt; use a built app.
- **"No Wi-Fi interface found":** the adapter is off or missing.
- **Windows shows a location message:** turn on location access for desktop apps, then scan again.
- **Linux: "nmcli ... was not found":** install NetworkManager, or the system uses another network manager.

## Related tools

[Wi-Fi Site Survey](wifi-survey.md) · [Wi-Fi Channel Planner](wifi-channels.md) · [802.11 Rate Calculator](wifi-rates.md) · [MAC Vendor Lookup](mac-vendor.md)
