# Cron and Timer Builder

> Build or paste a schedule in cron or systemd `OnCalendar=` syntax, read it in plain English with the next runs in any time zone, explain a whole crontab, and write a crontab line, systemd timer and service units, a Kubernetes CronJob or a Windows schtasks command.

**Sidebar group:** Systems · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Write a cron line or systemd timer without looking up field order.
- Check what an existing `0 3 1 * 1` really does before you change it (it runs on the 1st AND every Monday).
- Move a cron job to a systemd timer, a Kubernetes CronJob or a Windows scheduled task.
- Read a server's crontab in one pass: what each line does, when it runs next, and lines that will not work as written.
- See when a job runs in UTC while you work in another zone, and which runs a DST change skips or repeats.

## Quick start

1. Type an expression, or click a preset (**Daily 02:00**, **Weekdays 08:00**, **Last day of month** and so on). Cron and systemd syntax are told apart automatically.
2. Read the plain-English line, the equivalent cron and `OnCalendar=` forms, and the **Next runs** table.
3. Pick the **Time zone for next runs** (servers often run in UTC).
4. Fill in the **Job**: a name, the command and optionally a user.
5. Pick an output tab (**crontab**, **systemd timer**, **Kubernetes**, **Windows schtasks**), then **Copy** or **Save...**.

To read a whole crontab, switch to **Explain crontab** and paste the output of `crontab -l`, `/etc/crontab` or a file from `/etc/cron.d`.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Expression | A cron schedule or a systemd calendar event. | Empty |
| Auto / Cron / systemd | How the expression is read. Auto picks cron for five fields or an `@` word, systemd otherwise. | Auto |
| Minute ... Day of week | The five cron fields. Editing one rewrites the expression as cron. | Filled from the expression when it has a cron form |
| Time zone for next runs | Zone the next runs are shown in, and written into the outputs (`CRON_TZ=`, `OnCalendar= ... zone`, `timeZone:`). | Local |
| Next runs count | How many runs to list. | 10; up to 50 |
| Name | Unit file names, CronJob name and task name, lower-cased with other characters replaced by `-`. | `my-job` |
| Command | What the job runs. | `/usr/local/bin/my-job.sh` in the outputs |
| Run as user | Adds the user column to the crontab line (for `/etc/crontab` and `/etc/cron.d`), `User=` to the service and `/RU` to schtasks. | Empty |
| Persistent | `Persistent=true`: systemd runs a missed job at the next boot. | On |
| User timer | Writes the install steps for `systemctl --user` and leaves out `User=`. | Off |
| RandomizedDelaySec | Spreads start times, for example `5min`. | Empty |
| Image | Container image for the CronJob. | `busybox:1.36` |
| System crontab | In Explain crontab: read a user column after the schedule. | Off |

### Cron syntax

Five fields: minute (0-59), hour (0-23), day of month (1-31), month (1-12 or `JAN`-`DEC`), day of week (0-7 or `SUN`-`SAT`, 0 and 7 are Sunday). Each field takes `*`, a value, a range `1-5`, a step `*/15` or `1-30/2`, and lists `1,15`. Shorthands: `@yearly` (`@annually`), `@monthly`, `@weekly`, `@daily` (`@midnight`), `@hourly` and `@reboot`.

Quartz and Spring expressions (six or seven fields, `?`, `L`, `W`, `#`) are rejected with a message: crontab does not support them.

### systemd syntax

`[weekdays] [[year-]month-day] [hour:minute[:second]] [zone]`, for example `Mon..Fri *-*-* 02:30:00`, `*:0/15`, `*-*~01 23:00` (last day of each month), `2027-06-01` or `daily Europe/Berlin`. Components take `*`, values, ranges `1..5`, repeats `0/15` and lists. The shorthands `minutely`, `hourly`, `daily`, `weekly`, `monthly`, `quarterly`, `semiannually` and `yearly` work. A missing time means `00:00:00`. Fractional seconds are not supported.

## Reading the results

- **Meaning:** the schedule in words, for example "At 08:00 and 17:00, Monday through Friday".
- **cron / OnCalendar=:** the same schedule in the other syntax. When there is no cron form (seconds, years, days counted from the end of the month), the reason is shown instead.
- **Next runs:** local time in the chosen zone and ISO 8601 with the offset. A note marks a run whose local time does not exist that day (clocks go forward) or happens twice (clocks go back).
- **Warnings:** day-of-month and day-of-week both set (cron ORs them), a schedule that never runs (February 30), and steps written as `5/10` that some crons reject.

Worked example: `0 0 1 * 1` reads "At 00:00, on the 1st of the month, or on Monday", with a warning that cron ORs the two day fields. Its systemd form is two lines, `OnCalendar=*-*-01 00:00:00` and `OnCalendar=Mon *-*-* 00:00:00`, because systemd ANDs the fields of one event; a timer runs on either. Windows schtasks cannot express it as one trigger, and the tab says so.

**Explain crontab** lists each job with its schedule, user (system crontab), command, meaning and next run, and each variable line (`PATH`, `MAILTO`, `SHELL`, `CRON_TZ`) with what it does. It flags an unescaped `%` in a command (cron turns it into a newline), lines that do not parse, and crontabs with no `PATH` or `MAILTO`. A `CRON_TZ=` line changes the zone used for the lines after it.

## What the results do and do not tell you

- The next runs follow the documented rules of Vixie cron and cronie, and of systemd.time(7). Other crons (BusyBox, fcron, macOS launchd) differ in details such as DST handling and the `5/10` form.
- Behavior at DST changes depends on the daemon: cronie runs skipped jobs after the change and avoids running repeated hours twice for most jobs; systemd works on real time. The notes mark the runs to check.
- `CRON_TZ` works with cronie (RHEL, Fedora, Arch); Debian and Ubuntu cron ignore it and use the system zone.
- Kubernetes `timeZone` needs Kubernetes 1.27 or later; without it the controller's zone (usually UTC) applies.
- schtasks output covers the schedules it can express in one trigger: every N minutes or hours, daily, weekly on chosen days, monthly on chosen days or the last day. Others need several tasks or extra triggers set up in Task Scheduler.

## Online activity and privacy

Nothing is sent on the network. The last expression, job fields and options are saved in the app's local settings.

## Export and projects

**Export** writes the schedule, the next runs and the generated files, or the explained crontab as a table, as PDF, HTML, Markdown or text, and can add it to a project. See [Export and redaction](../export-and-redaction.md). **Save...** writes a `.timer`, `.service` or CronJob YAML file. Selected text in any tool can be sent here with **Send To**: one line fills the expression, several lines open Explain crontab.

## Troubleshooting

**"6 fields: this looks like Quartz or Spring cron".** Drop the seconds field (and the year) and replace `?` with `*`.

**No cron form.** The schedule uses seconds, years or days from the end of the month. Use the systemd timer, or run cron daily on the 28th to 31st and test the date in the command.

**The systemd timer has two OnCalendar lines.** That is how a timer expresses cron's OR between day of month and day of week.

## Related tools

- [Timestamp Converter](timestamp-converter.md) to convert a run time between zones and formats.
- [Config Templates](config-templates.md) to generate the same job for many servers.
