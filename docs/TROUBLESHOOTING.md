# Troubleshooting

Short entries: symptom, cause, fix. Central-server problems (certificates,
enrollment, expired agents) are in
[INSTALL.md → When it goes wrong anyway](INSTALL.md#when-it-goes-wrong-anyway).

## Mac

**Red bar "The service lacks “Full Disk Access”", log shows
`ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`.** The service has no Full Disk
Access, so it sees no file access. Grant it to the *responsible program*:
as a LaunchDaemon that is `/usr/local/bin/deelpe` (System Settings →
Privacy → Full Disk Access, `+`, ⌘⇧G); started from a terminal it is the
terminal (iTerm, Terminal.app). Then **Restart service…** in the app. On
MDM-managed Macs see
[INSTALL.md → macOS via MDM](INSTALL.md#macos-via-mdm-jamf-intune-kandji).

**"Service not reachable", `Bootstrap failed: 5: Input/output error`.**
Since macOS 27, launchd refuses a LaunchDaemon plist that carries the
`com.apple.quarantine` flag; `/var/log/system.log` (or `log show`) says
*Refusing to execute/trust quarantined program/file*. Apps built before
2026-09-17 copied the flag from the bundle. Update the app and click
**Reinstall…**, or by hand:
`sudo xattr -d com.apple.quarantine /Library/LaunchDaemons/ch.deelpe.daemon.plist`,
then `sudo launchctl bootstrap system /Library/LaunchDaemons/ch.deelpe.daemon.plist`.

**Service does not start or is killed with Bitdefender installed.** The
antivirus blocks the binary. Add an exception for `/usr/local/bin/deelpe`.

**Orange cloud icon next to a folder in the app.** A protected folder lives
inside a sync folder (iCloud Drive, Nextcloud, Dropbox, OneDrive). The sync client is on
the exception list, so data leaves through it without a warning. Move the
folder out of the sync tree or accept the gap.

**Red bar "Sensor eslogger failed: …" (or nettop).** The sensor process
exited. The service restarts it with a growing pause; the bar clears by
itself. If it stays, check `/var/log/deelpe.log` — usually Full Disk Access
or the antivirus (both above).

**Red bar "config.json changed outside the service" (or `learned.json`).**
The file was edited behind the service's back; the checksums no longer
match, and `/var/lib/deelpe/changes.log` gets a line. Intended: **Reinstall
service…** in the app loads the edited file; the bar stays until the service
writes that file itself again, for `config.json` with the next change you make
through the app. Not intended: read `changes.log`, then check who has
root.

**A process reports constantly.** A backup tool, indexer or similar reads
everything and has network access. Click **Ignore this process** in the
warning; the list is in the gear menu (or `deelpe ignore add`). Unsigned
processes are always reported.

**Nothing happens when testing.** Upload a file *from the protected folder*
with `curl -F`; a read from elsewhere is not a hit. The upload must exceed
4 KB; strict folders warn from the first byte.

## Windows

**The service "started and then stopped".** The agent is installed but not
enrolled. Without `C:\ProgramData\deelpe\central.json` it ends in its first
line, and the service control manager only shows its generic dialog. The
reason is in the log:

```powershell
& "C:\Program Files\deelpe\deelpe-winagent.exe" status
Get-Content C:\ProgramData\deelpe\agent.log -Tail 5
```

`not enrolled — run 'deelpe-winagent enroll' first` means the enrolment step
of the one-liner did not go through, usually because the agent URL does not
resolve on this machine or the token has expired. Enrol again and start the
service. `service install` answering *The specified service already exists*
(error 1073) is expected on a second run and harmless — the service is
already registered, only `service start` matters.

The service display name reads "DLPrevent file server agent" for **both**
roles. That is no evidence that `--endpoint` was lost; check the role in
`agent.log` as described in
[INSTALL.md → Agent on Windows](INSTALL.md#3-agent-on-windows).

**Agent installed, no warnings.** Event tracing delivers different keywords
per Windows release. Run
`deelpe-winagent trace --seconds 30`, open a file on the share and upload
it: both `file` **and** `net` lines must appear. See
[SERVER.md → Check once before first use](SERVER.md#check-once-before-first-use).

**Red sensor "network cage".** Arming the cage failed for the program named
in the message — the filtering platform refused the filters (no LocalSystem,
`FwpmEngineOpen0`/`FwpmGetAppIdFromFileName0` in the log with the error code,
"Base Filtering Engine" service stopped). The cage fails **open** by design, so
that program keeps its network: reads from a strict folder are still reported
and the copy is still deleted, but an upload out of a strict folder is no
longer stopped. The message stays until the next cage
arms successfully, so it does not clear by itself on an idle machine —
trigger a read from a strict folder to see whether it is still true.
Programs that are never caged (shell, browsers, critical processes) do not
turn this red; that is the browser connector's job, not the cage's.

**Red sensor "network cage" on a Mac.** The message says which part is
missing. *No network filter in this app* — the app in `/Applications` was
built without a Developer ID and carries no filter (INSTALL.md → Network
blocking). *The network filter relay ended* — the filter is not activated or
was switched off in System Settings; `/var/log/deelpe.log` has the relay's own
line (`DeelpeCageRelay: …`). *no answer from the network filter within
2 s* — the filter hangs; `systemextensionsctl list` shows its state. As on
Windows, the cage fails open and the message stays until a cage arms successfully.

**Red sensor "network cage" on Linux.** *run nft* — `apt install nftables`.
*No cgroup v2 hierarchy* — the machine boots with the legacy cgroup layout
(`systemd.unified_cgroup_hierarchy=0`). *nft: … Could not process rule: No
such file or directory* on a `socket cgroupv2` line — the kernel has no
`nft_socket` (seen on Docker Desktop's VM, 2026-09-15); a stock distribution
kernel has it.

**An upload or a paste is refused and nobody knows why.** Open the alert
under Alerts: the reason *blocked before sending* names the folder or the content rule,
with the number of hits and up to three masked samples. The browser's own
notice shows the same reason. Too many false hits: raise **Matches needed**,
or set the rule to **Monitor** and read the agent's log for a while.

**A content rule does not hit although it should.** Paste the text under
**Try it** in the rule. If it hits there, look at the agent's log for the
file: `content check: not all of it could be read` gives the reason
(encrypted, too big, no text layer …), see [CONTENT.md](CONTENT.md#what-can-be-read).
No line at all means the agent was not asked: the browser has not been
restarted since the installation, Chrome or Edge has no enrollment token, or
the copy did not come out of a protected folder. *not applied* under
**Agents → (row) → Content rules** means the agent has to be updated.

## Linux

**The agent never appears in the dashboard, or shows as offline.** Almost
always the service, almost never the network. In this order:

```bash
systemctl is-active deelpe                              # 1
sudo deelpe central status                              # 2
sudo grep -E 'central:|report not accepted' /var/lib/deelpe/agent.log | tail   # 3
```

1. Not `active`: `sudo systemctl enable --now deelpe`, then
   `journalctl -u deelpe -n 50 --no-pager` for why it did not come up on its
   own. A package built before 2026-09-12 did not start the service at all,
   so on a host installed from one of those this is always the reason. Those
   packages carry the same version number as the ones that do start it —
   `apt install` of the same version is a no-op, so use
   `apt install --reinstall ./deelpe_*_amd64.deb` to replace one.
2. "Not connected": the enrolment never landed. A token works once, so make
   a new one in the dashboard.
3. Every report that fails is logged as `report not accepted`, with the
   reason — certificate, refused connection.

"Offline" in the dashboard means no report for three times the reporting
interval, so about 90 seconds. A row that is there with "never" under
*Last report* means the enrolment worked and only the reporting is failing; no
row at all means the enrolment never reached the server (`nc -vz <server> 8444`).

**`deelpe status` shows `fanotify` red.** The service needs root
(`CAP_SYS_ADMIN`); a `User=` in the unit takes it away. The message names
whether the mount table could not be read or whether no filesystem accepted
a mark.

**`procnet` red.** `ss` is missing — `apt install iproute2`. The package
depends on it, so this only happens after a manual install of the binary.

**A protected folder produces nothing.** Check it is on a filesystem
fanotify actually marked:

```bash
journalctl -u deelpe | grep 'filesystems marked' | tail -1
```

Network filesystems are the ones to look for. Whether a CIFS or NFS mount
takes a mark depends on the kernel, and a folder on one that did not is not
being watched.

## Central server

**Admin password lost.** No reset command; see
[INSTALL.md → Admin password lost](INSTALL.md#admin-password-lost).

**Agent cannot reach the server, certificate errors, expired agents.**
[INSTALL.md → When it goes wrong anyway](INSTALL.md#when-it-goes-wrong-anyway).

**The dashboard shows the old version after an update.** The version on the
*Overview* page is the one compiled into the image, so the build used old code
or the old image is still running. Check in this order:

- `git status -sb` in the checkout says `ahead N, behind M` — `git pull`
  refused. The history on GitHub was rewritten once, on 2026-09-30 before the
  repository went public (commit authors); a checkout from before that still
  has the old commits under other hashes. If `git status` lists no files of
  your own, `git fetch origin && git reset --hard origin/main` puts it on the
  published history. `.env` is not tracked and stays.
- `grep -m1 '^version' Cargo.toml` in the checkout names the version you
  expect, before you build.
- `docker compose up -d` without `--build` starts the image that is already
  there. With the Docker install that is `--build`; with an image built by hand
  (the enterprise edition) it is `--no-build`, after the build.
- The browser holds the old page: reload with Shift.

**No email arrives.** Settings → Notifications → *Save and send a test email*
saves first and then sends, and shows the mail server's own answer. The three
usual ones:

- *Connection refused* — wrong host or port, or the server sits behind a
  firewall the central server cannot cross. In Docker, `localhost` is the
  container, not the host: a bridge running on the host is
  `host.docker.internal` (Docker Desktop) or the host's address on the bridge
  network.
- *Authentication failed* — a hosted mailbox usually wants an app-specific or
  SMTP-only password, not the one you sign in with.
- Nothing at all, no error — the mail went out and is stuck at the provider.
  Check the sender address: most servers refuse to relay for a `From:` that is
  not one of their own addresses, and some accept it and drop it silently.

The email goes out at most once per *collect for* window, so a freshly raised
alert can wait that long. An attempted upload in the browser does not wait.
`Since restart` on the same page counts what really left the building.

## "recovery action not set (Access is denied)" on `service start`

The service starts anyway — but without a recovery action the agent will
replace its program on an update from the dashboard and **then stay down**.

The permission is usually not the problem. Recovery actions containing
`SC_ACTION_RESTART` need a service handle with `SERVICE_CHANGE_CONFIG` **and**
`SERVICE_START`. Without the second one Windows answers "access denied" even
to an elevated administrator. The counter-test: `sc.exe failureflag <service> 1`
goes through (no restart in it), setting the actions does not.

Agents before this version asked only for `CHANGE_CONFIG` when catching up, so
they run into it. On a **fresh install** it never shows, because the handle
from `create_service` carries both rights. Set it by hand — one line, elevated
(the spaces after `reset=` and `actions=` are part of the syntax):

```
sc.exe failure deelpe-winagent reset= 600 actions= restart/5000/restart/30000/restart/120000//0
sc.exe failureflag deelpe-winagent 1
sc.exe qfailure deelpe-winagent
```

`qfailure` has to show `RESET_PERIOD (in seconds) : 600` and three `RESTART`
lines. The trailing `//0` is a fourth action, "none": without it Windows
repeats the last one forever, and a program that does not come up would
relaunch every two minutes.

## The agent stays on "update pending" or "update sent"

*Update pending* alone is no fault: the device waits for the rollout plan
(**Agents → Updates**), or the plan is paused. *Update sent* means it was
told. If that stays for more than a few minutes, the agent does not carry it
out.

The **`self-update`** sensor on the agent says why; it is in the agent list
when you expand the row. Three cases:

| Message | Cause | Fix |
|---|---|---|
| *cannot replace the program: … is not writable* | the service account may not create files in the program folder | `rights allow-self-update --account …` |
| *no recovery action: nothing would start this service again* | no recovery action with a restart | `sc.exe failure …` (above) |
| *the recovery action only covers a crash* | action is there, `failureflag` is missing | `sc.exe failureflag deelpe-winagent 1` |

No `self-update` sensor **and** no line about the program in the device's log
means it runs a version from **before** self-update. That one cannot see the
order at all — that version has to go onto the device by hand, see
[INSTALL.md](INSTALL.md).

In the last two cases the agent refuses to swap **on purpose**: it would
otherwise replace itself and stop, because nobody would start it again. An
outdated running agent beats an up-to-date dead one.

## Stopping, restarting or removing the agent is refused

The device is under [tamper protection](SERVER.md#tamper-protection):

| Where | Message |
|---|---|
| Linux, `systemctl stop` or `restart` | *Operation refused, unit deelpe.service may be requested by dependency only* |
| Linux, `apt`, `dnf` | *this agent is under tamper protection* |
| Linux, changing `/usr/bin/deelpe` or `/etc/deelpe/central.json` as root | *Operation not permitted* |
| Windows, `sc stop` | error 1052 |
| Windows, `sc config`, `sc delete` | *Access is denied* |

Release the device under **Agents** → **Release…**, or with its one-time code,
and try again. `deelpe protection status` shows the state on Linux. A changed
`/etc/deelpe/config.json` needs the release too, because the agent reads it
only when it starts.

`unrecognized subcommand 'protection'` during a `dnf upgrade` is harmless: the
new package asks the old agent, and before 0.5.0 it does not know the command.

## `checksum mismatch` on the enrollment command

The command carries the checksum of the program that was in place **when the
token was created**. If a new version was uploaded afterwards, it no longer
matches. Create a new token and the command is correct again.
