# Security

This document tells you how to report a security problem in Cornwall.
It also tells you what Cornwall does with administrator rights and root rights.

## Report a security problem

Do not report a security problem in a public issue.

1. Go to the [Security tab](https://github.com/sekacorn/Cornwall/security) of the repository.
2. Click **Report a vulnerability**.
3. Write what you found and how to make it occur again.

If the **Report a vulnerability** button is not there, open an issue with the title "Security contact".
Do not put details in that issue.
The maintainer then gives you a private way to send the details.

Only the latest release gets security fixes.

## What Cornwall does on each operating system

Cornwall does not send data to the network, with these exceptions:

- The LAN scan, when you start it.
- Reverse DNS, when you turn it on in **Settings**.

Cornwall runs without administrator rights or root rights.
Some features need these rights. Cornwall keeps these features optional.

### Windows

- Blocks use Windows Firewall rules with the name `Cornwall block: <program path>`.
- Upload limits use Windows QoS policies with the name `Cornwall limit <hash>`.
- Both need administrator rights.
- **A block or a limit applies to the program for all user accounts on the computer.**
  Windows Firewall rules and QoS policies match the program path, not the user.
  Thus, if you block `C:\Program Files\App\app.exe`, the app is blocked for every user.
- Firewall rules stay after Cornwall stops and after a restart.
  QoS policies stop when Windows restarts. Cornwall sets them again when it starts.
- Cornwall starts `netsh.exe` and `powershell.exe` from `System32` with full paths.
  It does not use a shell. A program path goes to PowerShell in an environment variable, never in the script text.

### macOS

Cornwall on macOS only monitors traffic.
It has no part that runs with root rights.

### Linux

Blocks and upload limits on Linux use a helper that runs as root.
The helper is the same program file, started with `Cornwall --helper`.
pkexec starts it and asks for your password.
In an AppImage, pkexec starts the `.AppImage` file.
The window of Cornwall never runs as root.

#### What the helper accepts

The helper reads commands only on its standard input.
Only the Cornwall process that started it holds this pipe.
The helper has no socket, no file and no other way in.

The helper accepts one command, `apply`, with the full list of rules:

```
apply<TAB>n
<path><TAB><block 0 or 1><TAB><upload limit in bit/s, 0 = no limit>
```

The helper checks each value again, because it runs as root:

| Value | Check |
|---|---|
| `n` | A number from 0 to 4096. |
| Path | A full path that starts with `/`. No `.` or `..` parts. No `"` and no control characters. No space at the start or at the end. At most 4096 bytes. |
| Block | Exactly `0` or `1`. |
| Limit | `0`, or a number from 64000 to 10000000000. |

A line with another format makes the helper refuse the full list.
If a rule line does not arrive in 10 seconds, the helper removes all rules and stops.

The helper puts no path into the nftables script and no path into a cgroup name.
These contain only a hash of the path and numbers.
The helper starts `nft` and `tc` with full paths from `/usr/sbin`, `/sbin`, `/usr/bin` or `/bin`.
It does not use a shell and it does not use `PATH`.

#### Whose processes the helper changes

The helper changes only the processes of the user who started Cornwall.
pkexec gives the helper this user in the `PKEXEC_UID` variable.
A user cannot change this value.
If `PKEXEC_UID` is missing or is not a valid user ID, the helper does not start.

A process must have both a real user ID and an effective user ID that are equal to that user.
The helper checks a process when it starts a program and again once each second.
Thus, a process that changes its user is matched by the user that it runs as when the helper checks it.
A process that the helper moved stays in its group if it changes its user later.
These are the special cases:

- **sudo and pkexec:** a program that you start with `sudo` or `pkexec` runs as root.
  Cornwall does not block or limit it.
- **Set-user-ID programs:** a set-user-ID program that you start has another effective user ID.
  Cornwall does not block or limit it, also if its path is in the list.
- **Child processes:** a new process starts in the cgroup of its parent.
  Thus, a program that a blocked program starts is also blocked.
  This is also true for a set-user-ID program that a blocked program starts.
  This only takes rights away. It gives no rights.
- **Cornwall started with sudo:** you do not need to do this.
  Cornwall then shows the message "You don't need sudo. Cornwall asks for your password only when a rule needs it."
  The window runs as root and starts the helper without pkexec.
  The helper then acts for the user in `SUDO_UID`, the user who typed `sudo`.
  If `SUDO_UID` is not set, the helper acts for the user in `PKEXEC_UID` (Cornwall started with pkexec), or else for root.
  The **Block & Limit** tab shows the user: "Rules apply to: <user>".
  The window trusts `SUDO_UID` because it already runs as root.
  The helper still does not start if the value that it gets is missing or not valid.
- **Files made as root:** when the window runs as root through sudo, it gives the files that it makes in its data folder to the user in `SUDO_UID`.
  It does this only for a data folder in that user's home folder or next to the program.
  It changes only the folder and the files directly in it, and it does not follow links.
  Thus, Cornwall can use its data again when you start it without sudo.
- **Other users:** the same program of another user is not changed.

#### If Cornwall or the helper stops

The rules work only while Cornwall runs.

| Event | Result |
|---|---|
| You quit Cornwall. | The helper removes all rules, moves the processes back and stops. |
| Cornwall crashes or is killed. | The pipe closes. The helper removes all rules, moves the processes back and stops. |
| Cornwall hangs but does not stop. | The rules stay until Cornwall stops. |
| The helper is killed (for example `kill -9`). | The rules stay. The next helper removes them when it starts. You can also run `Cornwall --cleanup`. |
| The computer restarts. | All rules are gone. Linux keeps none of them after a restart. |

Before the helper moves a process, it writes the cgroup that the process came from to `/run/cornwall/state`.
Only root can read this file: the folder has mode 0700 and the file has mode 0600.
When the next helper starts, it moves each process back to its cgroup from this file, and then deletes the file.
It checks the start time of each process, so a new process with an old process ID is not moved.
If the file is missing or cannot be read, a process goes to the cgroup of its parent process, or else to the root cgroup.

#### The helper program file

pkexec runs the program file that you started, as root.
This is often an `.AppImage` file in a folder that your user can write to, for example `Downloads`.
A program that already runs as your user can replace this file before you type your password.
Then the replaced file runs as root.
All programs that ask for root rights with pkexec and are not installed by the system have this problem.

To prevent it:

- Check the path in the password dialog before you type your password.
- Keep the `.AppImage` file in a folder that only root can write to, for example `/opt/cornwall/`.

## Remove all Cornwall rules

To remove every rule that Cornwall made, do one of these steps:

- In **Settings**, click **Remove all Cornwall rules…**, then click **Yes, remove all**.
- In a terminal, run `Cornwall --cleanup`.
  On Windows, use a terminal that runs as administrator.
  On Linux, pkexec asks for your password.
  If you run `sudo Cornwall --cleanup`, Cornwall removes the rules as root.
  Then it gives up root for good and becomes the user in `SUDO_UID`, only to empty the saved list in that user's data folder.
  As root without sudo, the saved list does not change. Cornwall then tells you how to empty it.

Cornwall shows each item that it removed.
It also removes rules that are not in its list, for example from another copy of Cornwall.
