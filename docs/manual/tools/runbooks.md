# Runbooks

> Step-by-step checklists for known problems. Start one in a project, and each step opens the tool that checks it, with the address or name you gave already filled in.

**Sidebar group:** Workspace · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Work through a known problem (branch VPN down, one-way audio, mail in spam) the same way every time.
- Hand a junior engineer or another team a procedure that opens the right tools in order.
- Build your own runbooks for your network and keep them next to the built-in ones.

## Quick start

1. Open **Runbooks** (top of the sidebar, under Workspace) and pick a runbook, for example **Branch VPN down**.
2. Read the steps on the right, then click **Start in project...**.
3. Fill in the fields the runbook asks for (for the VPN runbook: peer address, phase 1 name, WAN interface). The steps update as you type. Leave any you do not know.
4. Pick an existing project or **New project...**, then click **Start**. [Projects](projects.md) opens with the checklist.
5. Work the steps. A step's tool button opens that tool, with the field value filled in where the tool takes it (Dig and Traceroute get the peer address). Run the tool, then **Export > Add to project** and click **Open** to come back.
6. Tick each step and add a note on what you found. Export the project when you are done.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Runbook list | Built-in runbooks, then your own, with their step count. | |
| Copy and edit (built in) / Copy | Makes an editable copy. Built-in runbooks cannot be changed. | |
| Edit, Delete | Change or remove one of your runbooks. Checklists already in projects are not changed. | |
| New template | An empty runbook. | |
| Start in project... | Asks for the runbook's fields, the project and the checklist name, then adds the checklist and opens the project. | A new project is named after the runbook unless you type a name. |
| Fields (when starting) | Values filled into the steps and hints wherever the runbook has `{key}`, and passed to the tools that take them. | Optional. Up to 200 characters each. A field left empty shows as `<field name>` in the steps. |

### Editing a runbook

| Part | What it does |
|---|---|
| Name, Description | Shown in the list and in the project's export. |
| Fields | What the runbook asks for at start. Each gets a key from its name (`Peer address` becomes `{peer-address}`); write the key in a step or hint to put the value there. Up to 20. |
| Step text and hint | What to check, and how (commands, what to look for). Both can hold `{key}` placeholders. |
| Tool | The tool the step's button opens, or none for a manual step. |
| Open with | For tools that take an address, name or similar (Dig, Traceroute, Port Scanner, TLS Inspector ...), which field's value the tool opens with. |

Your runbooks are stored in `runbook_templates.json` in the app data folder.

## Reading the results

The checklist in the project shows the values you gave under its name, then the steps with the placeholders filled in. The project export prints the values as a table above the steps.

### Worked example: Branch VPN down

Start **Branch VPN down** with peer address `203.0.113.20`, phase 1 name `to-branch` and WAN interface `wan1`, in a new project named `Branch 12 VPN down`.

1. **Resolve 203.0.113.20 and confirm it is the address configured as remote-gw**: skip and tick it when the peer is a static address.
2. **Trace to 203.0.113.20**: the Traceroute button opens Visual Traceroute with the address in. Run it, add it to the project.
3. **Check the tunnel state**: the hint reads `diagnose vpn ike gateway list name to-branch`.
4. **Run the IKE debug on both ends and analyze it**: open the [IPsec Debug Analyzer](ipsec-debug.md), collect the debug from both FortiGates with the filter on `203.0.113.20`, paste both and add the analysis to the project. Note its headline in the step.
5. to 8. are conditional: sniff the WAN only if the analyzer reports lost packets, compare configs only if it shows a proposal, ID or selector difference, check routes and run a flow debug only if IKE is up but traffic fails.

## What the results do and do not tell you

- A runbook is a list of what to check; it does not run anything by itself. Each tool still needs you to start it.
- Only tools that take a single value (an address, a name, a URL) open with a field filled in. Paste-based tools such as the IPsec Debug Analyzer open empty.

## Online activity and privacy

None. Runbooks and checklists stay on this computer. Field values (addresses, tunnel names) are stored in the project, so treat project exports as sensitive and use **Redacted...** before sharing.

## Related tools

- [Projects](projects.md), where checklists live and the report is exported.
- [IPsec Debug Analyzer](ipsec-debug.md), the core of the VPN runbook.
