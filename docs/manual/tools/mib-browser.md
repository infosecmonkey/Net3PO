# MIB Browser

> Import MIB files into a library kept between sessions, then browse and search the OID tree with each object's syntax, access, named values, index and description.

**Sidebar group:** Discovery and SNMP · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Find the OID for a counter or status you want to poll or alert on, and what its values mean.
- Read what a vendor object actually reports (units, ranges, named values) before building a check.
- See which varbinds a trap carries before configuring the receiver or NMS.
- Check that a vendor MIB set is complete: the library lists modules whose imports are not loaded.

## Quick start

1. Click **Import files** and pick one or more MIB files, or **Import folder** to import every MIB in a folder and its subfolders (for example a vendor's MIB bundle, unzipped).
2. Also import the standard MIBs your vendor's MIBs import (SNMPv2-MIB, IF-MIB, ENTITY-MIB and others). The library summary says how many modules have missing imports; click it to see which.
3. Expand the tree, or type in **Search**: a name (`ifOperStatus`), `MODULE::name`, an OID (`1.3.6.1.2.1.2.2.1.8`) or an instance (`ifDescr.3`). Press Enter to open the first match.
4. Click a node to see its details. Click an index, augments or varbind name to jump to it.
5. **Copy OID** copies the dotted OID. **Walk in SNMP Walk** opens SNMP Walk with that OID filled in; enter the device and click Walk there.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Import files | One or more MIB files, any extension. Each module in a file is stored separately. | |
| Import folder | Every file in the folder and up to 4 levels of subfolders (5000 files at most). Files that are not MIBs are counted and skipped. Hidden files and links are skipped. | |
| Search | Name, `MODULE::name`, dotted OID, OID prefix or instance. Matches exact names first, then prefixes, then substrings. | |
| Search descriptions too | Also match words in DESCRIPTION text. | Off |
| Remove (library list) | Remove a module from the library. Nodes that depended on it are unplaced again. | |

Importing a module that is already in the library replaces it.

## Reading the results

**Tree.** Each node shows its name, its last OID arc and a tag: the access for objects (`read-only`, `read-write`, `not-accessible`), `notification` for traps (in amber), or the macro for groups and compliance statements.

**Details:**

- **Role:** `scalar` (poll `.0`), `table`, `entry` (a row, with its index), `column`, `notification` or `node`.
- **Syntax** as written, and **Base syntax** when it names a textual convention (for example `DisplayString` is `OCTET STRING (SIZE (0..255))`).
- **Display hint**, **Units**, **Status** (`deprecated` and `obsolete` are flagged), **Index**, **Augments**, **Default**.
- **Varbinds** for notifications: the objects the trap carries.
- **Values:** the named INTEGER or BITS values, from the object or its textual convention.
- **Description** and **Reference** as written in the MIB.

**Library list:** per module, the nodes placed and problems: imports from modules that are not loaded, and nodes not placed because their parent is unknown.

## What the results do and do not tell you

- The tree shows what the MIBs define, not what a device implements. Use SNMP Walk to see what the agent actually returns.
- The parser reads the clauses a browser needs. It does not check MIBs against the SMI rules; a MIB that loads here may still fail a strict compiler.
- Names from a module whose imports are missing may be unplaced until you import those modules.

## Online activity and privacy

None. Imported files are copied into the `mibs` folder in the app data folder (shown in the library list) and loaded again at every start.

## Export and projects

No export. Use **Copy OID** to take an OID to another tool.

## Platform notes

Works the same on macOS, Windows and Linux. Net-SNMP installs standard MIBs that can be imported as a folder: `/usr/share/snmp/mibs` on macOS and most Linux distributions.

## Troubleshooting

- **"N modules with missing imports":** import the modules named under Problems. Standard MIBs come with Net-SNMP or from the IETF; vendor MIBs from the vendor's support site.
- **"no MIB module found":** the file has no `NAME DEFINITIONS ::= BEGIN ... END`. It may be a release note, an archive or a compiled MIB.
- **Names still show as numbers in SNMP Walk:** the object's module, or a module it depends on, is not in the library.

## Related tools

[SNMP Walk](snmp-walk.md) · [SNMP Trap Receiver](trap-receiver.md) · [SNMP Sweep](snmp-sweep.md) · [Switch Port Mapper](port-mapper.md)
