# Serial Console

> A console terminal for USB serial adapters and built-in serial ports, with chipset detection, standard line settings, Send Break and session logs.

**Sidebar group:** Remote · **Works offline:** yes (talks only to the serial port you open) · **Needs admin rights:** no (on Linux your user must be in the `dialout` group, see below)

## When to use it

- Console into a switch, router or firewall that has no IP yet, or that you locked yourself out of.
- Watch boot messages, interrupt the boot loader or get into ROMMON with **Break**.
- Capture a full console session to a file, with timestamps, for a ticket or change record.
- Find out which COM port or `/dev` node a new USB-C or USB-A serial adapter got, and which chipset it uses.

## Quick start

1. Plug in the adapter and the console (rollover or RJ45-to-DB9) cable. The port list rescans every 2 seconds.
2. Click the port. USB adapters are listed first; built-in and Bluetooth ports are under **Show other ports**.
3. Pick a **Preset** or set **Baud**, **Data bits**, **Parity**, **Stop bits** and **Flow control**. The default is 9600 8N1, no flow control.
4. Click **Connect 9600 8N1** (the button shows the settings). The session opens in a tab.
5. Press Enter to wake the console. If you see nothing or garbage, disconnect and try another baud rate.
6. Use **Log to file** to start capturing, **Break** to send a break, and **Disconnect** when done.

The settings you connect with are remembered per port and loaded the next time you pick it.

## Inputs and options

Port list:

| Item | What it shows |
|---|---|
| Path | The device to open: `COM3` on Windows, `/dev/cu.usbserial-XXXX` or `/dev/cu.usbmodemXXXX` on macOS, `/dev/ttyUSB0` or `/dev/ttyACM0` on Linux. |
| Name | The USB product string, or the detected chipset. |
| VID:PID and chipset | USB vendor and product ID in hex, and the chipset label, for example `0403:6001 · FTDI FT232R`. |
| Manufacturer, S/N | USB descriptors reported by the adapter, when present. |
| also /dev/tty.* | macOS creates two nodes per port. The `cu` (callout) node is the one to use; the `tty` (dial-in) node is folded into it. |
| open | The port is open in a tab. |
| Refresh | Rescan now. The list also rescans every 2 seconds while the panel is open. |

Chipsets detected by vendor ID: FTDI (`0403`), Prolific PL2303 (`067B`, and ATEN UC-232A `0557:2008`), Silicon Labs CP210x (`10C4`), WCH CH340/CH341/CH343/CH9102 (`1A86`), Microchip (`04D8`), Cisco USB console (`05A6:0009`), STMicro virtual COM, Arduino, Raspberry Pi, Espressif and SEGGER. Other `ttyACM` or `usbmodem` devices show as **USB CDC-ACM**.

Line settings:

| Field | What it means | Default / accepted values |
|---|---|---|
| Preset | Fills in the line settings. | 9600 8N1, 115200 8N1 |
| Baud | Line speed. | 1200 to 921600 from the list, or **Custom** (50 to 4000000). Default 9600. |
| Data bits | Bits per character. | 5, 6, 7, 8. Default 8. |
| Parity | Parity bit. Mark and space are not supported. | None, Even, Odd. Default None. |
| Stop bits | Stop bits per character. | 1, 2. Default 1. |
| Flow control | RTS/CTS (hardware) or XON/XOFF (software). Most consoles use none. | None, RTS/CTS, XON/XOFF. Default None. |
| Enter sends | What the Enter key sends. | CR (default), LF, CR LF |
| Local echo | Show what you type, for devices that do not echo. | Off |

Session toolbar (per tab):

| Control | What it does |
|---|---|
| Echo, CR/LF | Change local echo and the Enter mode during the session. Saved for the port. |
| Break | Holds a break condition for about 300 ms. Used to interrupt boot (for example ROMMON on Cisco). |
| DTR, RTS | Toggle the modem control lines. Both are asserted on connect. RTS is locked when RTS/CTS flow control is on. |
| Log to file / Stop log | Appends received data to a file you choose. Tick **Timestamps** first to prefix each line with the local time (`[2026-01-02 03:04:05.678] `). |
| Clear | Clears the screen and scrollback. |
| Copy all | Copies the whole terminal text, scrollback included, to the clipboard. |
| Disconnect | Closes the port. The tab stays so you can read or copy the output; **x** on the tab closes it. |

Select text and press Cmd+C (macOS) or Ctrl+Shift+C to copy a selection. Plain Ctrl+C goes to the device.

## Common baud rates

| Rate | Typical use |
|---|---|
| 9600 8N1 | Cisco IOS and IOS-XE, Juniper, Palo Alto, Aruba, most FortiGate models, most switches |
| 115200 8N1 | Some FortiGate models, many Linux-based appliances, U-Boot, Raspberry Pi and other boards |
| 19200, 38400, 57600 | Older gear, or a console speed someone changed |

If the device's speed is unknown, try 9600 first, then 115200. Garbage characters usually mean the wrong baud rate.

## Reading the results

The terminal shows exactly what the device sends; nothing is parsed. The tab dot is green while the port is open and grey once it closes. The reason appears under the toolbar and in the terminal, for example:

```
[Disconnected: device removed]
```

That means the adapter was unplugged. Plug it back in and connect again from the port list.

## What the results do and do not tell you

- The chipset label comes from the USB vendor and product ID. Counterfeit chips use the same IDs, so the label says what the adapter claims to be.
- No output does not mean no device: check the cable (console ports need a rollover cable or an RJ45-to-USB console cable), the baud rate, and press Enter.
- Writes are capped at 64 KB per paste and 256 KB queued. At 9600 baud a long paste takes time; wait for it to finish.
- Scrollback is 10,000 lines on screen; up to 2 MB is kept for redrawing after a tool switch. Use **Log to file** for long sessions.
- Up to 8 serial sessions can be open at once.

## Online activity and privacy

Nothing goes on the network. The tool reads and writes only the serial port you open. The last line settings per port are saved in the app data folder (`serial_settings`). Session logs are written only to the file you choose.

## Export and projects

No report export. Use **Log to file** or **Copy all** to keep session output.

## Platform notes

**macOS.** Use the `/dev/cu.*` node. FTDI and CDC-ACM devices (including many vendor USB console ports) use built-in drivers. Recent macOS versions also drive many CH34x and CP210x adapters. Prolific, and older CH340 or CP210x adapters, may need the vendor driver.

**Windows.** Ports are `COM1`, `COM3` and so on. Windows Update usually installs FTDI, Prolific, CP210x and CH340 drivers; CDC-ACM devices use the built-in `usbser` driver. Find the port in Device Manager under **Ports (COM & LPT)**. "Access denied" usually means another program (PuTTY, another terminal) has the port open.

**Linux.** The kernel includes `ftdi_sio`, `pl2303`, `cp210x`, `ch341` and `cdc_acm`. Adapters appear as `/dev/ttyUSB*` (USB-serial chips) or `/dev/ttyACM*` (CDC-ACM). Run `dmesg | tail` after plugging in to see which node was created. Serial devices belong to the `dialout` group (`uucp` on Arch). Add yourself with `sudo usermod -aG dialout $USER`, then log out and back in. On Ubuntu, the `brltty` package can grab CH340 adapters; remove it if the port appears and then disappears.

Vendor driver pages: [FTDI](https://ftdichip.com/drivers/vcp-drivers/), [Prolific](https://www.prolific.com.tw/), [Silicon Labs CP210x](https://www.silabs.com/developer-tools/usb-to-uart-bridge-vcp-drivers), [WCH CH340](https://www.wch-ic.com/products/CH340.html).

## Troubleshooting

**No USB serial adapter found.** The driver is missing or the cable is charge-only. See the platform notes, check Device Manager or `dmesg`, and try another USB port or cable.

**Permission denied opening /dev/ttyUSB0.** Your user is not in the `dialout` group (Linux). Add it as above and log in again.

**... is unavailable. It may be open in another program.** Close `screen`, `minicom`, PuTTY or another tab using the port. On Windows this also appears when the COM port no longer exists.

**... is already open in another tab.** Switch to that tab, or close it first.

**Garbage characters.** Wrong baud rate or framing. Disconnect and try 9600, then 115200.

**Nothing appears.** Press Enter. Check the cable type (rollover), try **Local echo** to see your typing, and confirm flow control is None.

**Disconnected: device removed.** The adapter was unplugged or reset. Reconnect it and open the port again.

**Logging stopped: ...** The log file could not be written (disk full, file removed, no permission). Start logging again to a different file.

## Related tools

[SSH](ssh.md) · [TFTP Server](tftp-server.md) · [Syslog Server](syslog-server.md) · [MAC Vendor Lookup](mac-vendor.md)
