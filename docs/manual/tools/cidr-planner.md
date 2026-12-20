# Cloud CIDR Planner

> Carve a VPC, VNet or VCN range into subnets per tier and zone, sized for the hosts each needs after the addresses AWS, Azure, Google Cloud or Oracle Cloud keep in every subnet. Plans around ranges already in use and exports Terraform, FortiGate address objects or CSV.

**Sidebar group:** Cloud · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Lay out a new VPC: public, private and data subnets in three availability zones, each tier summarizing into one route.
- Check that a range will fit what the application team asked for, after the provider's reserved addresses.
- Keep a new VPC clear of on-premises networks, other VPCs and VPN peers.
- Hand the result to the cloud team as Terraform, or load the subnets into a FortiGate as address objects and groups.

## Quick start

1. Pick the **Provider** and type the **VPC range**, such as `10.0.0.0/16`.
2. List the **Availability zones** (or regions for Google Cloud), comma separated.
3. Add tiers: a name and the hosts each subnet needs, or click **Add public, private, data**.
4. Paste any **Ranges in use** so the plan avoids them.
5. Read the plan, then pick an export: **Terraform**, **FortiGate objects** or **CSV**, and **Copy** or **Save**.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Provider | Decides the reserved addresses and size limits per subnet. | AWS |
| VPC range | The VPC, VNet or VCN CIDR. Host bits are cleared with a warning. | IPv4 CIDR |
| Name | Used in subnet names (`{vpc}`) and FortiGate group names. | Empty |
| Availability zones / Regions | One subnet per zone for each tier marked **Every zone**. Azure and Oracle subnets are regional, so leave it empty there unless you want one subnet per zone anyway. | Empty: one subnet per tier |
| Group by | **Tier** puts each tier's subnets in one block so the tier summarizes into one route or firewall object. **Zone** puts each zone's tiers in one block. | Tier |
| Spare zones | Room kept free in each block for zones added later. | 0 |
| Name pattern | Tokens `{vpc}`, `{tier}`, `{zone}` (or `{az}`) and `{n}` (zone number). Empty tokens and doubled hyphens are dropped. | `{vpc}-{tier}-{zone}` |
| Tiers | Name; **Every zone** (or a single subnet with exactly this name, such as `GatewaySubnet`); hosts each subnet needs, **Headroom %** (size for this much more than the hosts asked for) or a fixed prefix; for single subnets, an optional fixed CIDR. | One empty row, headroom 0 |
| Ranges in use | CIDRs or addresses, one per line or comma separated; `#` starts a comment. | Empty |

For Azure, **Add Azure gateway, firewall, Bastion and Route Server subnets** adds GatewaySubnet (/27), AzureFirewallSubnet (/26), AzureFirewallManagementSubnet (/26), AzureBastionSubnet (/26) and RouteServerSubnet (/27) with the names Azure requires.

## Reading the results

- **Tiles:** the VPC size, how much is planned (including spare room kept for later), what is left free, and the number of subnets and usable hosts.
- **Checks:** ranges in use that overlap the VPC (the plan goes around them), subnets the provider does not allow, names Google Cloud would reject, tiers that do not fit, and a VPC outside RFC 1918 or 100.64.0.0/10.
- **Address map:** the whole VPC from left to right, colored by tier, with spare room in gray and ranges in use in red. Hover a block for its CIDR.
- **Subnets:** in address order, with the usable range and the **Reserved** addresses the provider keeps (for example `10.0.16.0, .1, .2, .3, .255` in AWS). Do not assign those to instances, appliances, load balancers or static routes. Click a row to see what each reserved address is for.
- **Change one subnet:** in the clicked row, pick its own prefix or type a fixed CIDR. The subnet is marked **edited** and moves out of its tier block; its old slot is listed as spare. **Back to the tier** undoes it.
- **Summary routes and spare room:** the CIDR that covers each tier (or zone), for route tables, security groups and firewall policies, and the room kept free in each.
- **Free space:** what is left, as the fewest CIDR blocks.

## How subnets are placed

Each subnet gets the smallest prefix whose usable addresses cover the hosts asked for (plus headroom). AWS keeps 5 addresses, Azure 5, Google Cloud 4, Oracle Cloud 3 and Generic 2, so 251 hosts fit an AWS /24 but 252 need a /23. Blocks are placed largest first at the lowest free address that is aligned to their size, which keeps the space unfragmented and every tier summarizable. When there are three zones, a tier's block holds four subnets; the fourth is listed as spare.

## What the results do and do not tell you

- The plan is IPv4 only. IPv6 subnets in AWS, Azure and Google Cloud are /64s from a provider-assigned block.
- Limits checked are the documented ones: AWS VPCs /16 to /28 with subnets /16 to /28, Azure and Google Cloud subnets down to /29, Oracle VCNs /16 to /30. Account quotas and secondary ranges are not checked.
- Kubernetes pod and service ranges (EKS, AKS, GKE) are not sized here.

## Exports

- **Terraform:** `aws_subnet`, `azurerm_subnet`, `google_compute_subnetwork` or `oci_core_subnet` resources with variables for the VPC, resource group, network or compartment. Availability zones and regions are filled in from the zone names.
- **FortiGate objects:** `config firewall address` with an object per subnet and `config firewall addrgrp` with a group per tier that has two or more subnets. Review before pasting into the CLI.
- **CSV:** one row per subnet with the usable range and reserved addresses.
- **Export** saves the plan as HTML, PDF, Markdown or text, with the address map, or adds it to a project.

## Online activity and privacy

None. Everything is calculated on this computer.

## Platform notes

Works the same on macOS, Windows and Linux.

## Troubleshooting

- **"Not enough room in ... for ...":** the VPC is too small for the tiers, zones and spare zones asked for. Use a larger VPC, fewer spare zones, less headroom or **Group by: Zone**.
- **"... already covers the whole VPC range":** a range in use contains the VPC. Pick another range.
- **A tier is missing:** enter its hosts or a prefix.

## Related tools

- [Subnet Calculator](subnet-calculator.md): select a subnet in the plan and right-click to open it there.
