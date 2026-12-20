# mDNS / UPnP Browser

> List what is advertising on the local segment: Bonjour / DNS-SD services (mDNS) and SSDP / UPnP devices, grouped by address.

**Sidebar group:** Discovery and SNMP · **Works offline:** no (multicast on the local link, only when you click Browse) · **Needs admin rights:** no

## When to use it

- Find printers, scanners, cast targets, NAS boxes, smart-home hubs and other devices on a VLAN without scanning it.
- Check a guest or IoT network for devices that advertise SSH, VNC, SMB, Telnet or other remote access.
- Spot a router with UPnP Internet Gateway Device (IGD) turned on, which lets any host open inbound ports.
- See the model, firmware string and admin page a device reports about itself.

## Quick start

1. Pick the **Interface** on the segment you want to browse, or leave **Default**.
2. Leave **mDNS** and **SSDP / UPnP** ticked, or untick one.
3. Click **Browse**. Devices appear as they answer; the browse ends after **Listen (s)** seconds, or click **Stop**.
4. Type in **Filter** to narrow the cards (name, service type, port, vendor). Several words must all match.
5. Click **Details** on a card for TXT records, SSDP search targets, UPnP services and the description URL.
6. Use **Export** to save the list or add it to a project.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Interface | The IPv4 interface to send and listen on. | Default (the interface the OS uses for multicast) |
| Listen (s) | How long to listen for answers. | 6; 2 to 30 |
| mDNS | Ask for DNS-SD services on `224.0.0.251:5353`. | On |
| SSDP / UPnP | Send an `ssdp:all` M-SEARCH to `239.255.255.250:1900`. | On |

## How it works

**mDNS.** The browse asks `_services._dns-sd._udp.local` for every service type on the link, plus about 30 common types directly, then asks for each new type it hears. It asks again at 1 and 3 seconds. Queries go out from a temporary port with the unicast-response bit set, so Bonjour and Avahi answer the app directly. When the OS lets the app share UDP 5353 with its own mDNS service, the browse also listens there and asks from that port, which catches simple devices that answer only by multicast. Answers give the instance name, SRV port and target host, TXT records and addresses.

**SSDP / UPnP.** Two M-SEARCHes (MX 2) go out. For each device that answers, the description file named in its `LOCATION` header is read, but only when that URL is plain HTTP to the same private or link-local address that answered. No redirects are followed, the file is capped at 256 KB and the request times out after 3 seconds. The friendly name, manufacturer, model, device type, services and admin page come from that file.

## Reading the results

**Summary.** Device and service counts, and how many devices advertise remote access or UPnP port mapping.

**Cards**, one per address:

- **Name**: the UPnP friendly name, else the mDNS instance name, else the host name or address.
- **Tags**: `mDNS`, `UPnP`, `IGD` (red: a UPnP Internet Gateway with a WAN connection service) and `remote access` (amber).
- **Model**: from TXT keys such as `model`, `am`, `md` or `ty`, or from the UPnP description.
- **Admin**: the device's admin page. It is shown only when it points back to the same device; click to open it in your browser.
- **Services table**: friendly label, DNS-SD type, port and instance name. Remote access services (SSH, SFTP, VNC, RDP, Telnet, SMB, AFP, FTP, NFS) are amber.

A service is listed under the address of its SRV target host. A Bonjour Sleep Proxy that answers for a sleeping Mac shows that Mac's services under the Mac's address, not the proxy's.

## What the results do and do not tell you

- Only devices that answered during the browse are listed. A device that does not advertise, or one hidden by client isolation, a host firewall or a VLAN boundary, will not appear.
- mDNS and SSDP are link-local: devices across a router show up only if the network runs an mDNS or SSDP reflector.
- What a device advertises is what it says about itself. A listed SSH service may still refuse logins; an unlisted one may still be open. Use the Port Scanner to confirm.
- Your own computer is not listed (multicast loopback is off).

## Online activity and privacy

The browse sends multicast queries on the chosen interface and reads UPnP description files from devices on the same segment. Nothing goes to the internet and nothing runs until you click **Browse**.

## Export and projects

**Export** gives a device table, an Exposure section (remote access services and IGD routers) and the service types seen. It can be saved as HTML, PDF, Markdown or text, or added to a project.

## Platform notes

- **macOS:** the first browse may show a prompt asking to allow the app to find devices on the local network, or to accept incoming connections. Allow it, or nothing will answer.
- **Windows:** Windows Firewall may ask once to allow the app on private networks. Allow it. If 5353 is held exclusively, a warning says that multicast-only devices may be missed; most devices still answer.
- **Linux:** works without extra rights. Avahi shares 5353 normally.

## Troubleshooting

- **Nothing answered:** check the interface, that the network is not a guest network with client isolation, and that the OS firewall allows the app to receive UDP.
- **"could not share UDP 5353" warning:** another program holds the port exclusively. Bonjour and Avahi devices still answer the direct queries.
- **"UPnP description could not be read":** the device answered the search but its description file did not load within 3 seconds or was not valid XML.

## Related tools

[DHCP Monitor](dhcp-monitor.md) · [LLDP / CDP Neighbors](lldp.md) · [Ping Sweep](ping-sweep.md) · [Port Scanner](port-scanner.md) · [MAC Vendor Lookup](mac-vendor.md)
