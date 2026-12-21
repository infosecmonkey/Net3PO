# Permissions Calculator

> Read and build Unix permission modes (octal, `ls -l` and chmod clauses), see what a umask gives new files, explain POSIX ACLs from `getfacl`, and read Windows `icacls` output in plain English.

**Sidebar group:** Systems · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Turn `rwxr-sr-x` into `2755`, or `u+x,g-w` into the resulting mode, before you run chmod.
- Check why a user cannot open a directory (read without execute), or why a shared folder lets people delete each other's files (world-writable, no sticky bit).
- Pick a umask for a service account and see the modes new files and directories get.
- Read a `getfacl` listing and find the entries the mask quietly cuts back.
- Explain an `icacls` listing on a share: who has what, where it applies, what is inherited, and which grants are too broad.

## Quick start

1. **chmod:** type `755`, `drwxrwsr-x` or `u+x,g-w`, or click the grid. Tick **Directory** for a folder.
2. Read the octal, `ls -l` and chmod forms, the meaning per class and any warnings.
3. Type a **Path** to get ready-to-run commands, including the `find` pair that sets directories and files separately.
4. **umask:** type `022` or `u=rwx,g=rx,o=`.
5. **POSIX ACL:** paste the output of `getfacl <path>`.
6. **Windows icacls:** paste the output of `icacls <path>`.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Mode | Octal (1 to 4 digits), an `ls -l` string (with or without the type letter and a trailing `+`, `.` or `@`), or chmod clauses. | Empty |
| Start from | The mode chmod clauses are applied to. | 644 |
| Directory | Read execute as "enter", apply `X`, and show directory commands. A `d` in an `ls -l` string sets it too. | Off |
| Grid | Owner, group and others by read, write and execute, plus setuid, setgid and sticky. Clicking rewrites the mode in octal. | |
| Path | Used in the commands. Quoted for the shell when needed. | `path` |
| umask | Octal, or the `umask -S` form that lists what is allowed. | Empty |
| It is a directory | For getfacl: describes rights as list, create and delete, enter; and flags default entries on a file. | On |

### chmod clauses

`[ugoa][+-=][rwxXst]`, several clauses separated by commas, and several operators per clause (`u+x-w`). `g=u` copies another class. `X` adds execute only for directories or files that already have an execute bit. Without a class (`+w`), bits in the umask (022 here) are left alone, as chmod does.

## Reading the results

**chmod** shows the octal mode, the `ls -l` form, the chmod clauses that set exactly this mode, a line per class saying what it allows, and what each special bit does here.

Warnings include: a world-writable directory without the sticky bit, any world-writable file, 777, setuid or setgid without the matching execute bit (`S`), a setuid program others can write to, and directories with read but no execute (names can be listed, nothing can be opened).

Commands for a directory include `find <path> -type d -exec chmod 0755 {} +` and `find <path> -type f -exec chmod 0644 {} +`, which keep execute off plain files, and the one-step `chmod -R u=rwX,g=rX,o=rX <path>`.

**umask** shows the umask in octal and `-S` form, then the mode of new files (666 minus the umask) and new directories (777 minus the umask) with the same detail as chmod.

**POSIX ACL** lists each entry with its permission, the **Effective** permission after the mask (highlighted when the mask removes something), and its meaning. The `ls -l` line shows what `ls` prints: with an ACL, the group bits are the mask and a `+` follows. Commands recreate the ACL (`setfacl --set`), add only the named entries (`setfacl -m`), set the default ACL, copy it to another file, back up a tree and remove it.

Worked example: `user:bob:rwx` with `mask::r-x` shows Effective `r-x` and the warning "user:bob is set to rwx but the mask r-x cuts it to r-x". A later `chmod g+w` on the file raises the mask and gives Bob write access, which is often a surprise.

**Windows icacls** lists each entry: principal (well-known SIDs such as `*S-1-1-0` are named), Allow or Deny, rights in words (`F` Full control, `M` Modify, `RX` Read and execute, and specific rights such as `WD` write data / create files), where it applies (from the `OI`, `CI`, `IO` and `NP` flags, for example "This folder, subfolders and files") and whether it is inherited (`I`). Warnings mark broad groups (Everyone, Users, Authenticated Users, Domain Users) with write or more, explicit Full control for accounts other than SYSTEM and Administrators, SIDs with no name (usually deleted accounts) and deny entries. Commands back up the permissions (`/save`), recreate the explicit entries on another path, and reset to inherited permissions.

## What the results do and do not tell you

- A mode shows what the file allows, not what a user gets: an ACL, SELinux or AppArmor, a read-only mount, or `root` can change the outcome.
- On a directory, deleting a file needs write and execute on the directory, not on the file.
- The icacls view covers the listing pasted. Share permissions (SMB) apply on top of NTFS permissions; the stricter of the two wins.
- Group membership is not resolved: the tool cannot tell whether a user is in `EXAMPLE\Finance`.

## Online activity and privacy

Nothing is sent on the network and nothing is stored. Pasted listings may contain account and path names; use a redacted export before sharing. See [Export and redaction](../export-and-redaction.md).

## Export and projects

**Export** writes the current tab (mode, umask, ACL or icacls) with warnings and commands as PDF, HTML, Markdown or text, and can add it to a project. Selected text in any tool can be sent here with **Send To**: a mode fills chmod, `getfacl` output opens POSIX ACL and `icacls` output opens Windows icacls.

## Troubleshooting

**"An octal mode has at most four digits".** Drop a leading type digit; for example `100755` from `stat` or Git is type `100` plus mode `0755`.

**"Cannot tell the path from the principal".** Paste the whole `icacls` output, including the indented lines; their indent marks where the principal column starts.

**"named entries need a mask:: entry".** Hand-written ACL text is missing `mask::`. setfacl adds one unless `-n` is used.

## Related tools

- [Cron and Timer Builder](cron-builder.md) for scheduled jobs on the same servers.
- [SSH](ssh.md) and [SFTP](sftp.md) to apply the commands on a server.
