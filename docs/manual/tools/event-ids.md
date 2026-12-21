# Event ID Lookup

> Windows event IDs by provider, with the fields worth reading and what to watch for, plus the codes inside them: logon types, NTSTATUS, Kerberos result codes and ticket encryption types.

**Sidebar group:** Systems · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- A ticket says "lots of 4625s on the file server": find out what 4625 is and what Status 0xC000006A means.
- A Kerberos failure (4771) shows FailureCode 0x18 or 0x25.
- You need the PowerShell or wevtutil command to pull one event from a server's log.
- You remember the behavior (DCSync, Kerberoasting, firewall rule added) but not the ID.

## Quick start

1. Type an event ID, a hex code or a few words. Results update as you type.
2. Pick a **Group** (Security, Active Directory, System, Sysmon, Defender ...) to narrow the list.
3. Click an event for its meaning, the fields to read, a caution, the log it is written to and the code tables that apply.
4. **Copy** the Get-WinEvent or wevtutil command and run it on the Windows machine.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Event ID, code or words | A number searches event IDs under every provider. A hex value (`0xC000006A`, `c000006a`, `0x18`) searches the code tables. Words must all appear in the group, provider, title, description or fields. Numbers and words combine: `sysmon 1`, `logon type 3`. | Empty lists every event |
| Group | Limits events to one group. | All |
| Code tables | Shows one full table: logon types, NTSTATUS, Kerberos result codes or ticket encryption types. | |

## Reading the results

**Codes** match a hex value or words. The same hex value can mean different things in different tables: `0x18` is a wrong password as a Kerberos result code (4771 FailureCode, 4768 Status) and RC4 export as an encryption type. Read the table name.

**Events** list the ID, group, title and provider. The same ID means different things under different providers: Sysmon 1 is a process creation, Kernel-General 1 is a time change. The provider column tells them apart.

The detail row shows:

- what the event means, in one or two sentences;
- **Read:** the event data fields that matter;
- a caution: when it is routine and when it is worth a second look;
- **Log:** the channel it is written to;
- the code tables that apply (4625 has logon types and NTSTATUS, 4768 has Kerberos codes and encryption types);
- a **Get-WinEvent** command (filtered by log, provider and ID) and, where the log name is fixed, a **wevtutil** command for the 20 newest.

Worked example: `4625` shows "An account failed to log on". Open **NTSTATUS in this event**: SubStatus `0xc000006a` is a wrong password, `0xc0000064` a user name that does not exist. Many 0xc0000064 from one source is user name enumeration.

## What the results do and do not tell you

- The list covers the events most used in troubleshooting and investigation, not every event Windows can write. An ID that is not listed may still be normal.
- Explanations say what to look at. No single event, alone, shows a compromise.
- Several events only appear when the matching audit policy (object access, directory service changes, NTLM auditing) or Sysmon is configured.
- Firewall events moved to new IDs in Windows 11 and Server 2022 (2097, 2099, 2052 instead of 2004, 2005, 2006); both are listed.

## Online activity and privacy

None. The tables are built into the app.

## Export and projects

There is no export. Copy commands with **Copy**. Hex codes and IDs selected in other tools can be sent here with **Send To**. [Event Log Analyzer](event-log.md) has a **Look up** button for the selected event, and its explanations and decoded fields use the same tables.

## Troubleshooting

**"No match" for an ID you can see in Event Viewer.** It is not in the table. Event Viewer's General tab has the provider's own description.

**A code is not found.** NTSTATUS needs all 8 hex digits or the `0x` prefix (`c000006a` or `0xC000006A`).

## Related tools

- [Event Log Analyzer](event-log.md) to load an EVTX export (as XML or CSV) and filter, explain and report on it.
- [Permissions Calculator](permissions.md) for the access rights in 4663 and 4670.
