# Timestamp Converter

> Paste a timestamp from a log, AD attribute or packet and see it in UTC, a chosen time zone, this computer's zone and every other common format. Also: time between two dates, durations in every notation, and a meeting grid across time zones.

**Sidebar group:** Utilities · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Turn an epoch number from a firewall log, API response or SIEM export into a readable time, without guessing whether it is seconds or milliseconds.
- Decode Active Directory attributes such as `lastLogonTimestamp`, `pwdLastSet` or `accountExpires` (Windows FILETIME) and LDAP generalized time (`whenCreated`).
- Line up events from devices that log in different zones, or in syslog format with no year.
- Check what a local time means around a daylight saving change.
- Work out a date some days, weeks or months from now or from a given time: a certificate or password expiry, a retention cut-off, a change window.
- Find how long an outage lasted, how old a certificate or account is, or how many business days are left before a deadline (**Between** tab).
- Read an uptime or elapsed time from `ps`, PowerShell or a log (`2-04:13:07`, `1.02:03:04`, `PT5M30S`) and convert it, or add up a list of call or job durations (**Duration** tab).
- Find an hour that works for people in several time zones (**Meeting grid** tab).

## Quick start

1. Open **Timestamp Converter**.
2. Paste a timestamp into the input box. Results update as you type.
3. Pick a zone in **Show in** (zones are grouped by region; with the list open, type the start of a name such as `Europe/Madrid` to jump to it), or click **This computer** or **UTC**. The choice is remembered.
4. Read the main card, headed "Read as ...". Check any notes under the heading.
5. Click **Copy** next to the format you need.
6. Click **Now** at any time to load the current time.
7. For date math, type an amount, pick a unit and a direction (**from now**, **before now**, or **after** / **before the timestamp above**) and click **Calculate**. The tool writes the expression into the box, so you can edit it.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Timestamp | The value to convert. Leading and trailing spaces are ignored. | Empty. Up to 200 characters. See accepted formats below. |
| Now | Fills the box with the current Unix seconds and shows the current time in every format. | |
| Show in | IANA time zone used for the **Selected zone** row, and for reading inputs that carry no zone. Remembered between sessions. | This computer's zone. The list offers every zone the system knows, grouped by region, with this computer's zone and UTC at the top. |
| This computer (zone) | Resets **Show in** to the local zone. | |
| UTC | Sets **Show in** to UTC. | |

Accepted input formats:

- **Integers**: tried as Unix seconds, milliseconds, microseconds and nanoseconds, and as Windows FILETIME / AD (100 ns ticks since 1601-01-01 UTC). Negative numbers are allowed.
- **Hex with `0x`**: read only as FILETIME, for example `0x1DD7448D1F5D800`.
- **Decimal with a fraction**, such as `1794668400.25`: Unix seconds with fraction.
- **LDAP generalized time**: `YYYYMMDDHHMMSS`, optional `.f` or `,f` fraction, then `Z`, `+HHMM`, `-HHMM` or nothing.
- **ISO 8601 / RFC 3339**: with `Z`, with an offset, with a `[Zone/Name]` annotation, or with no zone.
- **RFC 2822** (email headers): `Sat, 14 Nov 2026 15:00:00 +0000`.
- **Date math**: `now`, `90 days ago`, `in 3 months`, `6 weeks from now`, `2 years before now`, `now - 36h`, `+1y2mo`, `2 weeks before 2026-12-01`, `<any timestamp above> + 30 days`. Several terms can be combined (`1 year 2 weeks ago`), and an expression can be the base of another (`1794614400 + 1d + 2h`). Units: `s`/seconds, `m`/`min`/minutes, `h`/hours, `d`/days, `w`/weeks, `mo`/months, `y`/years (`m` is minutes; months are `mo`). Days, weeks, months and years are calendar units in the **Show in** zone: one day later is the same wall-clock time even across a DST change, and a month after January 31 is the last day of February (noted). Hours, minutes and seconds are exact.
- **Syslog dates**: RFC 3164 `Nov 14 09:34:50` (no year) and device style `Nov 14 2026 09:34:50.123`, optionally followed by `UTC`, `GMT`, `Z` or an offset like `+01:00`.

## Between, Duration and Meeting grid tabs

The tabs at the top switch between the converter and three related tools. Inputs are kept while you switch tabs or tools.

### Between

1. Type or paste a **From** and a **To** time. Both accept everything the converter accepts, including date math such as `30 days ago` and `in 6 months`. **Now** fills in the current time.
2. Pick the zone used for times without an offset and for calendar math. It defaults to this computer's zone.
3. Read the calendar difference at the top, then the exact elapsed time in days, hours, minutes, seconds, `HH:MM:SS` and ISO 8601.

| Result | What it means |
|---|---|
| Calendar | Years, months, days, hours, minutes and seconds, counted on the calendar in the chosen zone. |
| Weeks | The exact elapsed time with weeks as the largest unit. |
| Business days (Mon to Fri) | Monday to Friday dates from the From date up to the To date: the start day is counted, the end day is not. Holidays are not known. Turn off with **Business days**. |
| Days, Hours, Minutes, Seconds | Exact elapsed time in one unit, with decimals. |
| Clock changes | Each DST or offset change in the chosen zone between the two times (the first 20 are listed). When the clocks moved, a note gives both the wall-clock difference and the elapsed time, which differ by the change. |

If **To** is before **From**, the figures are the distance back in time and a note says so. **⇄** swaps the two.

### Duration

Type a length in any of these forms. The tool shows it in all of them.

| Input | Example | Read as |
|---|---|---|
| Bare number | `93784`, `2.5` | Seconds |
| Units | `1d 2h 3m 4s`, `1.5h`, `90min`, `500ms`, `2 hours, 30 minutes` | `ns`, `us`, `ms`, `s`, `m` (minutes), `h`, `d`, `w` and the words. Decimals allowed. |
| Clock | `26:03:04`, `00:00:01.250` | Hours are not limited to 24 |
| Two-part clock | `05:30` | Minutes and seconds, as `ps` and media players write them. A note says so; write `00:05:30` style with three parts for hours. |
| ps / Slurm | `2-04:13:07` | Days, then HH:MM:SS |
| .NET TimeSpan | `1.02:03:04.5000000` | As PowerShell's `(Get-Date) - $start` prints it |
| Days and clock | `1d 02:03:04`, `1 day 02:03:04` | |
| ISO 8601 | `P1DT2H3M4S`, `PT0.5S`, `P2W` | Weeks, days, hours, minutes and seconds |

A leading `-` makes the duration negative. Months and years are refused because their length depends on the date: use **Between** with two dates instead. The largest duration accepted is 1,000,000,000,000 seconds.

**Sum**: put one duration per line, in any mix of forms. The total and average update as you type. Blank lines and lines starting with `#` are skipped, and lines that cannot be read are listed with the reason and left out of the total. Up to 5,000 lines.

### Meeting grid

1. The grid starts with this computer's zone and UTC. Add zones with **add a time zone** (up to 12) and remove them with **×**. Your zones and working hours are remembered.
2. The first zone is the reference: the **Date** and the overlap times are in that zone. Click another zone's name to make it the reference.
3. Set **Working hours** (default 09:00 to 17:00; an end earlier than the start means an overnight shift) and **Monday to Friday only**.
4. Read the summary line, for example `Everyone in working hours: 09:00 to 12:00 (3 hours) America/New_York`. Shaded cells are working hours; green cells are hours when everyone is working. `+1` or `-1` marks the next or previous day.
5. Click any hour to copy that time in every zone, one line per zone, ready for an invitation.

Each column is one hour from midnight in the reference zone, so zones with a 30 or 45 minute offset show times such as `05:30`. On a day with a clock change in the reference zone, a note says the day has 23 or 25 hours.

## Reading the results

Each likely reading is a card headed **Read as** followed by how the input was interpreted (for example "Unix seconds", "Windows FILETIME / AD timestamp (100 ns since 1601)", "ISO 8601 without zone", "Syslog (RFC 3164) date"). Notes under the heading state anything that was assumed. The card then lists:

| Row | Content |
|---|---|
| From now | Distance from the current time, such as `in 2 months 3 days (64 days)` or `5 hours 12 minutes ago`, counted in the **Show in** zone |
| UTC (ISO 8601) | `2026-11-14T15:00:00Z`, with fractional seconds only if present |
| Selected zone (name) | Local time in the chosen zone with abbreviation and offset |
| This computer (name) | The same in this computer's zone. Hidden when **Show in** is already this computer's zone. |
| Unix seconds | Whole seconds since 1970-01-01 UTC |
| Unix milliseconds | Milliseconds since 1970 |
| Windows FILETIME / AD | 100 ns ticks since 1601, or "before 1601" |
| LDAP generalized time | `YYYYMMDDHHMMSS.0Z` (UTC, whole seconds) |
| RFC 2822 | Email header form in UTC |

A reading is "likely" when it falls between 1990 and 2100. Readings outside that window are collapsed under "N other readings outside 1990 to 2100", showing only the UTC time. If no reading is likely, that section opens by itself.

### Worked example: FILETIME

Input `134391420000000000` with **Show in** set to `America/New_York`:

- Read as **Windows FILETIME / AD timestamp (100 ns since 1601)**
- UTC (ISO 8601): `2026-11-14T15:00:00Z`
- Selected zone: `2026-11-14 10:00:00 EST (UTC-05:00)`
- Unix seconds: `1794668400`, Unix milliseconds: `1794668400000`
- LDAP generalized time: `20261114150000.0Z`

Under "other readings" you would also see Unix nanoseconds, `1974-04-05T10:57:00Z`. That is a valid number of nanoseconds, but outside the 1990 to 2100 window, so it is shown as unlikely. Values of `0` or `9223372036854775807` get the note "AD uses 0 and 9223372036854775807 to mean never".

### Worked example: DST fold

Input `2026-11-01T01:30:00` with zone `America/New_York`. Clocks go back that night, so 01:30 happens twice. The tool shows two cards, never a guess:

- First occurrence, on daylight time: `2026-11-01T05:30:00Z`
- Second occurrence, on standard time: `2026-11-01T06:30:00Z`

Each card notes "This local time happens twice in America/New_York (clocks go back); this is the first (or second) occurrence" with its UTC offset.

For a local time that does not exist, such as `2026-03-08T02:30:00` in New York (clocks go forward), one card is shown with the note that the time does not exist, and it is "shown as if the old offset still applied".

### Notes you may see

- "No offset given; read as ZONE local time" or "No zone given; read as ZONE local time": the input had no zone, so the **Show in** zone was used. Change the zone and the result changes.
- "No year in the input; assumed 2026": RFC 3164 syslog dates take the current year in the selected zone.
- "With the assumed year this is in the future; the log may be from last year": the assumed date is more than a day ahead of now.
- "Zone "EST" not recognized (abbreviations are ambiguous); read as ZONE local time": only UTC, GMT, Z and numeric offsets are trusted after a syslog date.

A bare 14-digit number such as `20261114093450` is shown both as LDAP generalized time (if plausible) and as the numeric readings.

## What the results do and do not tell you

- For bare numbers the unit is inferred from the 1990 to 2100 window. If two units both land in that window, both cards are shown; you decide which is right.
- Inputs without a zone are interpreted in the **Show in** zone. That is an assumption, and it is stated on the card.
- Time zone abbreviations (EST, CET) in syslog dates are not interpreted.
- LDAP output is whole seconds only. Precision finer than 100 ns is lost in the FILETIME output.
- Input is limited to 200 characters.

## Online activity and privacy

None. Conversion and time zone data are local. Nothing is saved unless you export. See [Privacy](../privacy.md).

## Export and projects

**Export** appears once there is a reading. Formats: HTML, PDF, Markdown, Plain text and **Redacted...** (see [Export and redaction](../export-and-redaction.md)), plus **Add to project**. The report lists the input, the zones, and every reading (likely and unlikely, the latter marked "outside 1990 to 2100") with all format rows and notes. See [Projects and notes](../projects-and-notes.md).

## Platform notes

The **Show in** list comes from the system's time zone list, so it can differ slightly between operating systems. Conversion itself is the same on macOS, Windows and Linux.

## Troubleshooting

**"not a recognized timestamp. Try Unix seconds or ms, FILETIME, ISO 8601, LDAP generalized time, RFC 2822 or a syslog date."** The input matched none of the formats. Remove surrounding text such as field names or quotes.

**"unknown time zone: ..."** The **Show in** value is not a valid IANA zone name. Pick one from the list or click **UTC**.

**"number is out of range for every supported format".** The number is too large or small to be a valid date in any unit.

**"not a hex number".** The text after `0x` contains non-hex characters.

**"input longer than 200 characters".** Paste only the timestamp, not the whole log line.

**"months and years have no fixed length; use the Between tab with two dates".** The Duration tab only takes fixed-length units. Put the two dates in **Between**.

**"minutes and seconds must be below 60".** In a clock form, only the first part may be 60 or more (`90:00:00` is fine, `1:75:00` is not).

**"From: ..." or "To: ..." in the Between tab.** That end could not be read; the rest of the message is the converter's error for it.

**The result is a day or hours off.** The input probably had no zone and was read in the **Show in** zone. Check the note on the card and set the zone the device logs in.

## Related tools

- [Event Log](event-log.md)
- [Syslog Server](syslog-server.md)
- [NTP Checker](ntp-checker.md)
- [JWT and SAML](jwt-saml.md)
- [Encoder Workbench](encoder-workbench.md)
