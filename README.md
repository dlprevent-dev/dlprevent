<div align="center">

<img src="docs/images/logo.svg" alt="" width="128" height="128">

# DLPrevent

**Data-loss detection for Windows and Linux with a central dashboard**

You pick the folders; the tool warns when a program reads from one of them
and then sends data outward.

[![License](https://img.shields.io/badge/License-Apache%202.0-blue)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.90%2B-b7410e?logo=rust&logoColor=white)](rust-toolchain.toml)
[![Postgres](https://img.shields.io/badge/Postgres-18%2B-336791?logo=postgresql&logoColor=white)](docs/SERVER.md)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ed?logo=docker&logoColor=white)](docs/INSTALL.md)
[![Platforms](https://img.shields.io/badge/Agents-Windows%20%C2%B7%20Linux-555)](docs/INSTALL.md)

</div>

---


![DLPrevent 0.3.0 overview with sample alerts, online agents, hourly reads and top readers](docs/images/dashboard.png)

## Why this exists

Read the breach notifications of the past few years and one sentence keeps
coming back: *an employee transferred company files to a private account.*
Not a zero-day. Not a state actor. Somebody with legitimate access, a folder
they were allowed to open, and a browser tab.

That is the moment nothing in a normal security stack is looking at. The
firewall sees an ordinary HTTPS connection. The file server sees an
authorised user opening a file — to it, indistinguishable from opening it in
Word. The antivirus is quiet, the backup runs, the logs fill up with
nothing. And when it does come out, months later, the expensive part is
rarely the data itself. It is standing in front of a regulator, a customer
or a journalist and not being able to say **what** left, **when**, and **to
where**.

DLPrevent exists to make that question answerable on the day it is asked —
and, in the places where it matters most, to make the answer *"nothing did"*.

**Three things it gives you:**

- **The moment itself, not the aftermath.** A program reads from a folder
  you named and then sends data outward — that pairing is the alert, raised
  on the device within seconds and in the dashboard with the next report.
  It names the user, the process, the files and the destination. The copy
  onto a USB stick, the drag into an AI chat, the upload split into small
  pieces to stay under a threshold: all the same shape, all caught.
- **A record you can hand to a lawyer.** Every alert is kept, with its chain,
  its timestamps and its destination — for as long as you set, two years by
  default on the central server and up to ten, longer with the
  [enterprise edition](#enterprise-edition). The difference between a notification
  obligation you can fulfil and one you can only apologise for is this
  record.
- **A folder that really is closed.** Declare a folder strict and nothing may
  leave it except to destinations you listed — every other one is an alert
  from the very first byte, never learned away, never silenced. Tick
  **Enforce** as well and the agent stops acting politely: the sending
  program loses its network on all three systems, and on a Windows
  workstation the browser upload is refused before a byte moves (Firefox
  straight away; Chrome and Edge once the browser is enrolled in its
  vendor's management). On Windows workstations and Linux, choose
  **Report**, **Quarantine** or **Delete** for copies after the write.

**And a promise about what it is not.** This is a detection tool with a
narrow enforcement edge, not a guarantee. Nobody can stop a photograph of a
screen, and anyone who sells you otherwise is selling you something else.
Exactly where the edge runs — what is blocked, what is only reported, and
what is not seen at all — is written down in plain words under
[Scope, limits and your obligations](#scope-limits-and-your-obligations),
before you install anything. Treat that section as part of the product.

## Overview

Two parts, usable separately:
- **Standalone (experimental).** The **DLPrevent** menu-bar app plus a background service on
  the Mac. Runs on its own, with no outbound network access.
- **Central server.** A dashboard with login that agents report to, syslog
  intake for NAS boxes without an agent (Synology, QNAP, TrueNAS/Samba), and
  rules for business-critical folders with an alert on mass access and a
  learned baseline per user.

### Quarantine

Open **Monitoring → Quarantine** to review copies held on Windows workstations
and Linux devices. Each entry links to the related alert when available.
You can restore a file to its original path or permanently delete the retained
copy, one at a time or several ticked together. Offline devices receive queued
requests when they reconnect.

![Quarantine with sample Windows and Linux files, a queued restore, retained copies and available actions](docs/images/quarantine.png)

### AI agent monitoring

For a Linux host that runs **Hermes**:
- **[dlprevent-guard](https://github.com/dlprevent-dev/dlprevent-guard).** A
  container between the agent and its model provider that reports prompt
  injections and data on its way out. The Linux agent needs nothing extra:
  it already reads the agent's tool calls and the guard's findings, and shows
  both on the dashboard once the guard runs next to it. Under **Setup →
  Guard** administrators can make the guard's profiles, add text rules and
  assign a profile to each route. See
  [docs/HERMES.md](docs/HERMES.md#profiles-from-the-dashboard).

For larger organisations, an **[enterprise edition](#enterprise-edition)**
adds four-eyes approval, legal hold, alert retention past ten years, a
tamper-evident audit chain, SIEM and ticket connectors, compliance reports,
agent updates that go to pilot devices first, tamper protection per device,
sign-in against Active Directory (LDAP), an operator role, accounts limited
to some devices, and a watchlist that tells HR or management at once when someone who has given
notice takes data along.

**Language:** English throughout — app, dashboard, command line, protocol,
this documentation and the comments in the source.

## Scope, limits and your obligations

Read this before the first agent goes out. None of it is a setting in the
dashboard; all of it is the operator's decision.

**It detects. It does not make data loss impossible.** DLPrevent watches the
folders you name and reports when a program reads from one of them and then
sends data outward. An enforced strict folder can cage the sender and act
on an eligible copy after the write. A browser upload can be refused in
Firefox straight away, in Chrome and Edge once the browser is cloud-managed.
Everything else is reported after the fact, or not seen at
all — a photo of the screen, a private phone, an encrypted container, a
channel nobody monitors. Treat it as one control among several, never as the
one that makes the others unnecessary.

**It is not an antivirus and replaces no part of your security stack.** No
malware detection, no EDR, no backup, no patch management, no access
control, no firewall. A folder the wrong people can read is a permissions
problem, and DLPrevent will do no more than tell you it is being read.

**The network is yours to segment.** The agent port (8444) belongs in the
agent networks, the dashboard (8443) in the administration networks, and
syslog (5514, mapped from 514 in Docker) must never leave the internal
network — it is unauthenticated and the sender address can be forged. The
central server holds `ca.key`;
whoever takes that can enrol as any agent. Put the server on a segment that
matches what it is worth, keep its backups off the shared drive, and verify
the firewall rules rather than assuming them. The documentation names the
ports. Deciding where they may be reached from is your job, not the tool's.

**Inform and train the people you are watching.** The tool records who read
which file and where it went. In most jurisdictions that is personal data
and monitoring at the workplace, and it is regulated — in Switzerland the
DSG, Art. 26 ArGV 3 and Art. 328b OR, in the EU the GDPR and usually an
agreement with the works council. Inform your staff before the rollout,
obtain whatever approval applies to you, and train the people who read the
alerts: an alert nobody understands is an accusation waiting to be made
against the wrong person. Set `alert_retain_days` to a period you can
justify — the default of two years is a default, not a recommendation. This
paragraph is not legal advice; ask your own counsel.

**No warranty.** The [licence](LICENSE) provides the software as is and
disclaims all warranties, and that is meant literally. False positives,
missed events and a sensor that the next Windows or macOS release changes
underneath you are all possible; the checks built into the agent (`trace`,
`check`, `probe`) exist because of it. Run them, and re-run them after every
operating-system upgrade. Whether the tool is configured, segmented and
staffed well enough for what it is guarding is something only the operator
can judge, and it stays the operator's responsibility.

## Documentation

| Topic | Where |
|---|---|
| Install, update, uninstall, mass rollout, moving the server | [docs/INSTALL.md](docs/INSTALL.md) |
| Central server: dashboard, roles, rules, agents, NAS, API | [docs/SERVER.md](docs/SERVER.md) |
| Content rules: patterns, actions, formats, limits | [docs/CONTENT.md](docs/CONTENT.md) |
| Something does not work | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) |
| Building, layout, tests | [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) |
| Design and decisions | [docs/DESIGN.md](docs/DESIGN.md) |
| AI agents (Hermes): tool-call log, LLM guard, guarded folders, hardening | [docs/HERMES.md](docs/HERMES.md) |

## What it detects

- **Read, then send.** A program reads from a protected folder and then
  sends more than 4 KB outward. Volume is counted per program and
  destination, so slow trickling is caught too. A long upload is one
  warning whose volume grows, not one warning per measurement.
- **Process chains** such as `cat secret.pdf | curl -d @- …`: one program
  reads, another sends. The warning names both. Apps with helper processes
  (Safari reads in one process and sends in another) are merged.
- **Copies and renames.** A copy counts as the original for 24 hours.
  Copying out of the folder is itself a warning, including from Finder or a
  Nextcloud folder; a later upload of the copy is reported as well, naming
  the source.
- **Arrivals in the folder.** A file that lands *in* a protected folder is
  reported too, as a notice ("Arrived") rather than an alarm: who put it
  there, in which folder, and how many. It is the only direction the rest of
  this list does not cover — everything else follows the data outward. On
  the Mac the copy, move or hardlink names source and target, so the
  comparison alone decides. On Windows there is no copy event: the agents
  see the write and ask the file itself whether it has just come into being,
  so that saving a document that was already there stays quiet. A *move*
  inside the same drive keeps its creation time and is therefore not
  reported on Windows; over SMB — a file put into the share from a
  workstation — a new file comes into being on the server and is caught.
  Nothing is deleted or blocked for an arrival, and the learning phase never
  silences one. A process that puts files there constantly can be silenced on
  the allow list.
- **USB sticks and network drives.** A program that read from the folder
  writes or copies to an external or mounted volume. One warning per program
  and volume, with the file count. Linux recognises removable block devices
  and USB ancestry in sysfs. [Same-filesystem moves](docs/INSTALL.md#linux-moves-and-removable-storage)
  need runtime support for `FAN_RENAME`.
- **Strict folders ("block all").** A folder distributed by the central
  server can be declared off-limits: nothing may leave it except to
  explicitly allowed destinations (IP or network, optional port). Browser
  upload, AI service, PowerShell — only the destination counts. Such
  warnings appear from the first byte and are never learned. Optionally the
  service does not just report them but blocks: the browser upload before
  the first byte, the network of the sending program, the copy that left the
  folder.
- **Temporary permissions.** One device may send a file or a folder out of a
  strict folder to destinations you name, for 5 minutes to 7 days. It
  [ends by itself](docs/SERVER.md#temporary-permissions), offline too.
- **Copying out of a strict folder is forbidden as well** — to local disk,
  a USB stick or a network drive. The Mac reports copies. Strict rules with
  **Enforce** have separate choices for [Windows workstations](docs/INSTALL.md#windows-copy-actions)
  and [Linux](docs/INSTALL.md#linux-copy-actions). New dashboard rules start
  on **Report only**. Existing enforced Windows rules retain **Delete**.
  Windows quarantine requires a local NTFS volume.
  On Linux a rule can include [home directories](docs/INSTALL.md#home-directories)
  on ext4 and XFS (off by default, agent 0.3.5 or newer). Homes on NFS, SMB
  or Btrfs are only reported.
  Under **Monitoring → Quarantine**, administrators can restore a copy to
  its original path or permanently delete the retained copy. Files stay on
  the agent. Offline requests wait for the agent to reconnect.
- **Content rules.** Card numbers, IBANs, ID numbers, keywords or regular
  expressions in TXT, CSV, DOCX, XLSX, PPTX and PDF. Browser uploads and
  pastes on Windows are refused before they are sent, copies out of protected
  folders on Windows and Linux are reported or moved to quarantine. Only
  masked samples are stored. Needs agent 0.3.7 or newer.
  [What is checked where](docs/CONTENT.md).
- **Linux open guard.** The [dashboard and local configuration](docs/INSTALL.md#guarded-folders)
  can refuse file opens. A matching refusal in either policy wins. SFTP, or every
  program in an SSH session, can stay open for clients you name by IP or network
  (agent 0.3.6 or newer; whole SSH sessions 0.5.2).
- **AI agents (Linux).** Every tool call of a Hermes agent — tool, command,
  and the Telegram user who asked — goes into the agent's log, and an alert
  about one of its processes names the session and call behind it. A
  companion container, [dlprevent-guard](https://github.com/dlprevent-dev/dlprevent-guard),
  sits between the agent and its model and reports prompt injections and
  data on its way out as alerts. **Guarded folders** refuse the agent an
  open before the first byte — its shell gets `Operation not permitted` on
  `~/.ssh`, yours does not. See [docs/HERMES.md](docs/HERMES.md).
- **AirDrop and LAN neighbours** are labelled as such.
- **Detours to the same data:** Time Machine snapshots, system firmlinks and
  hard links count as the original.
- **Reputation check (optional).** The central server checks the destination
  IP of every alert against AbuseIPDB and shows how badly the address is
  known — one API key and one cache for the whole fleet, configured under
  Settings → Reputation. Only the IP address leaves the network, never a
  user, process, folder or file name. The Mac app shows the host name of the
  destination; only the DNS query leaves the machine.

System services that read every file and have network access (Spotlight,
Time Machine, iCloud, XProtect, Bitdefender) are on an exception list.
Unsigned programs are always reported.

## In the app

- Warnings arrive as notifications; a click opens the window. The icon turns
  red on a new warning and orange when a protected folder lives inside a
  sync folder (iCloud Drive, Nextcloud, Dropbox, OneDrive, Google Drive,
  Proton Drive), because the sync client stays on the exception list.
- "How" in a warning shows the route the data took to the sender.
- Filter field over the warning table: every word must occur, `-word`
  excludes. Export as CSV or JSON.
- "Ignore this process" for a service that reports constantly.
- Changes to the protection and exception lists need the admin password, so
  no program running as the user can quietly switch protection off.
- Warnings are kept for a year by default and survive restarts; every change
  to the lists is logged.

## Learning phase

For the first 7 days the service quietly collects which programs send to
which destination networks. Warnings appear in the table with the verdict
"learning" and no notification. After that the app shows "Review": go
through the list, strike out what you do not recognise, confirm. From then
on only what is new gets reported, what you marked "Always report", or what
deviates: much more volume than ever seen, or a time of day never seen
before. "Remember" in a warning makes a pair known. Unsigned programs are
never learned and always reported.

## Central server (dashboard for several devices)

For environments with file servers, NAS boxes and several workstations. One
installation per customer, deliberately without tenants. The server runs in
Docker or from an Ubuntu/Debian package. The Linux agent comes as a deb, or as
an [RPM for EL9](docs/INSTALL.md#rpm-for-enterprise-linux-9).
See the [Linux VM results](docs/INSTALL.md#linux-vm-checks) for the tested
kernels and architectures.

- **Dashboard with login:** open alerts, verdicts, reads per folder, top
  readers, working through warnings. Narrow the list by time, source,
  verdict, kind and destination reputation, and close what you have dealt
  with — one entry, a selection, or everything the filter matches.
- **Two-factor authentication:** TOTP or a passkey (WebAuthn), and you can
  require a second factor per role.
- **Single sign-on:** Microsoft Entra ID, Okta, Keycloak or any OpenID
  Connect provider. Groups at the provider decide who is administrator and
  who reads only; the provider's MFA replaces the local second factor.
  Users are added and removed at the provider, and a local account is never
  taken over by a sign-in of the same name.
- **Audit log:** who changed a rule, revoked an agent, closed an alert.
- **Agents enrol with one command.** An administrator uploads the installer
  once, or lets the server fetch a signed release by itself; the command
  shown in the dashboard downloads it onto the device,
  checks its checksum and enrols in one go. The agent generates its own key,
  the dashboard's fingerprint pins the server, and a token is good for
  one device or, for a mass rollout, for any number until you revoke it, for
  hours, days or weeks. Enrolled agents report every 30 seconds and pick up
  protected folders from the server.
- **Four roles from four artefacts:** Windows workstation and Windows file
  server share the same EXE, the role is chosen at enrolment; macOS gets the
  app bundle; Linux gets the program for its architecture (amd64, arm64).
- **Windows and Linux agents can update from the dashboard.** The program is staged on
  the server, its signature checked against the release key; an agent fetches
  it on its next report, verifies the checksum and restarts into it. One
  device first, or the whole fleet by plan: in a maintenance window, once at
  a set time, right away or by hand. Certificates renew without a new token.
- **Tamper protection.** Local administrators cannot stop, remove or replace
  the Windows and Linux agent in passing, a killed one comes back, and
  tampering becomes an alert. Planned work gets a maintenance window or a
  one-time code from the dashboard, with a reason in the audit log. Off by
  default, agent 0.5.0 or newer.
  [What it does not stop](docs/SERVER.md#what-it-does-not-do).
- **Several agents at once.** Select what the filter shows and finish the
  learning phase, order an update, revoke or delete for all of them — a
  thousand devices are not managed one row at a time.
- **NAS over syslog:** Synology, QNAP, TrueNAS/Samba send their file access
  log to the server; sources appear with the first packet and raise alerts
  once an administrator confirms them.
- **Rules for critical folders:** strict folder with allow list, hard-limit
  alert on mass access, learned baseline per user.
- **Email notifications:** SMTP to any server, with a switch each for
  alerts, an agent that stops reporting, and a destination with a bad
  reputation. One digest per window, not one mail per event.
- **Investigate:** findings over everything the alert filter matches: where
  data went, how much and when. The database answers; no model is asked.
- **AI assistance (optional).** **Explain this alert** in an alert: the server
  gathers what an administrator would otherwise look up by hand — the rule
  that matched, the destination's reputation, the same user's week, the same
  process across the fleet, the agent's log around that minute — and has a
  language model summarise it in three paragraphs. **AI summary** does the
  same for the findings of an investigation. It decides nothing and
  runs only on a click. Any OpenAI-compatible endpoint: Ollama in your own
  network, where nothing leaves the house, or a hosted one such as Infomaniak.
  Off by default; what went out is stored word for word next to the answer.
- **API keys** for a SIEM or a script. [Rules and a fetch script for Wazuh 4.x and 5.0](integrations/wazuh/README.md)
  are included.

## Blocking on Windows: what is caught and what is not

Detection at the file level is **after the fact**. A copy exists for a second
or two before the agent removes it, and a rename or repackaging escapes the
user-mode agent entirely. Closing that would take a kernel driver; one was
built and measured, and removed again on 2026-09-09 because it never loaded
outside a lab with Secure Boot off. Until a signed one ships, those ways out
of a strict folder stay open.

What does stop an upload works before the first byte and needs no driver: the
browser connector refuses and knows the target URL, and the network cage takes
the network from a program that has read from a strict folder. Browsers are
left out of the cage on Windows, because they belong to the connector. In **Firefox**
(137 and newer) the upload is blocked as soon as the agent is installed; its
policy is written there and then.

**Chrome and Edge** speak the same connector, but only honour it on a browser
their vendor counts as managed. The agent writes their policy too, yet until
the browser carries an enrollment token the policy shows up as an error and
nothing is blocked. Put the token (from Chrome Browser Cloud Management or the
Microsoft Edge management service) into the dashboard once; the agent writes it
to each browser and the block takes effect. Without it Chrome and Edge are
reported after the fact like everything else. Firefox needs no such enrollment.

## Enterprise edition

The free edition fully protects one company: detection, blocking, the
network cage, agents on all platforms, self-update, 2FA and passkeys, single
sign-on, the audit log, email, API keys, AI Explain and every security fix
stay free, and nothing that is in this repository moves behind a license.
The enterprise edition adds what only larger organisations need: compliance,
control and integration.

| Module | What you get |
|---|---|
| **Four-eyes approval** | Rule changes, revoking or deleting agents, user management, installing a license and changing single sign-on wait until a second administrator approves. Nobody approves their own change. |
| **A record you can hand to a lawyer** | Every alert is kept with its chain, its timestamps and its destination, for as long as you set: two years by default on the central server, and past the free edition's ten years for as long as your company has to keep it. A longer retention stays when the license ends. The difference between a notification obligation you can fulfil and one you can only apologise for is this record. |
| **Legal hold** | Alerts under investigation, with a reason such as the case number, are never deleted by retention — not even after the license ends. |
| **Audit integrity** | Every audit entry is sealed in a hash chain; one click names every entry that was changed, deleted or slipped in afterwards, and each sealed entry goes to your SIEM. |
| **Connectors** | Alarms pushed to Splunk, Elastic, Microsoft Sentinel, syslog (QRadar, Graylog, and [Wazuh through rsyslog](integrations/wazuh/README.md#with-the-enterprise-connector)), a Jira issue, a ServiceNow or TOPdesk incident, or a signed webhook — queued with the alert, retried until delivered. |
| **Compliance reports** | Per period: alarms with how fast and by whom they were closed, access to protected folders, administrative changes and the audit chain — evidence for ISO 27001 (A.8.12, A.8.15, A.5.24ff), nDSG/DSV and FINMA Circular 2023/1. Printable as PDF, as CSV, and monthly by e-mail. |
| **Watchlist** | Someone has given notice: HR or management get a mail as soon as that person raises an alert or reads unusually much. Every entry needs a reason and ends by itself after 90 days at most. The mail names neither the person nor what happened. No additional data is collected, and there is no risk score. Whether you may watch someone is for your company to clarify first. |
| **Pilot rollout** | A new agent program goes to the pilot devices first and is observed for as many hours as you set. If more devices fail than you allow, the rollout stops by itself. Everybody else follows by the plan. |
| **Protection per device** | Tamper protection that is always on or always off for chosen devices, whatever the switch for all of them says. |
| **Directory sign-in** | Signing in with the password from your on-premises Active Directory (LDAP), next to the single sign-on every edition has. Groups decide the role, and whoever leaves them is signed out within five minutes. |
| **Operators and device groups** | An operator role between administrator and read only: closes alerts and investigates, but changes no rule. And accounts that see only the devices of their site. |

**How it is licensed.** The enterprise server is a drop-in for the
open-source image: same database, same ports, same agents. The license is a
signed key you paste into the dashboard; it is checked offline, nothing
calls home, and air-gapped networks are fine. It is priced per active agent.
Above the number the dashboard warns, it never blocks. An expired license
keeps the modules running for 30 days; after that only the enterprise pages
stop — **detection and blocking on the agents never depend on a license.**

The edition also covers what is not code: support with an agreed response
time, a continuity clause (if the project stops, you get the source of the
version you run), and help with the rollout. Contact info@dlprevent.ch;
customers reach support at support@dlprevent.ch.

## Roadmap

- **Windows kernel driver for customers.** A minifilter is the only way to
  refuse a copy *before* it happens. The lab version is removed; a shippable
  one needs an EV certificate and Microsoft attestation signing. The same
  driver is needed to refuse deleting in a protected folder, and to let only
  the IP addresses you name open or delete files there.
- **Linux.** QUIC uploads still lack per-process byte accounting. See
  [copy and move prevention](docs/LINUX-PREVENTION.md) for the feasibility
  of enforcing a decision before a write or rename.
- **Refuse deleting on Linux.** Deleting in a protected folder, except from the
  IP addresses you name. It needs a component in the kernel (BPF LSM); whether
  the supported distributions allow that is still to be tested.
- **Cloud hosting on request.** A hosted central server per customer,
  operated by us. Ask via info@dlprevent.ch.

## License

DLPrevent is open source under the [Apache License 2.0](LICENSE): use it,
change it and pass it on, commercially too, as long as the copyright and
license notices go with it ([NOTICE](NOTICE)).

The [enterprise edition](#enterprise-edition) is licensed separately under
commercial terms and is not part of this repository. Everything in this
repository stays free under Apache 2.0.
