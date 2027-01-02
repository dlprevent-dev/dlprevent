# DLPrevent central server (deelpe-server)

Dashboard and collection point for agents and NAS syslog. Outwardly the
product is called DLPrevent; binaries, services and paths keep the name
`deelpe` (decision of 2026-09-05). Stage Z1 (2026-09-06): observe, do not
intervene — with the strict folder as the first exception. Decisions:
`docs/DESIGN.md`, section "Central server and server agents".

## What is in it

- One binary, Postgres 18+, interface embedded (Svelte).
- Three ports: dashboard 8443 (HTTPS), agents 8444 (HTTPS with client
  certificate), syslog on UDP and TCP. The binary listens on 5514 by
  default; Docker Compose publishes it as 514, and the .deb needs
  `DEELPE_SYSLOG_ADDR=0.0.0.0:514` in `/etc/deelpe-server/env` (the unit
  carries `CAP_NET_BIND_SERVICE` for that).
- Its own CA in `DEELPE_DATA_DIR` (`ca.pem`, `ca.key`; the directory is
  0700, for the service account only). The server
  certificate is issued from it for `DEELPE_SERVER_NAMES`. Browsers warn
  until `ca.pem` is imported, or until a reverse proxy with its own
  certificate sits in front (`--ui-http`).
- On first start `admin` is created with a random password; it is in the log
  (`journalctl -u deelpe-server` or `docker compose logs server`). Change it
  after signing in under Users → "Password". Interface, command line,
  protocol, documentation and the comments in the source are English.
- The agent programs, under `DEELPE_DATA_DIR/agents/`, uploaded in the
  dashboard and fetched from here by the enrollment command and by updates.

## Roles

**Read only** may read the overview, alerts and access counts. Quarantine,
rules, guard, agents, sources, groups, enrollment tokens, users, API keys,
settings, single sign-on and the audit log are for **Admin** only — including
through direct API calls. One exception there: `GET /api/binaries` lists and
hands out the stored agent programs to every signed-in account.

Read-only may not close warnings and may not send learning instructions.
Signing in, signing out, changing one's own password and setting up one's
own second factor stay possible.

The [enterprise edition](../README.md#enterprise-edition) adds an **operator**
between the two and accounts that see only some devices. In the database both
are read-only accounts: without the enterprise server an operator only reads,
and an account limited to some devices cannot sign in, because this server
could not keep the rest from it. The same goes for accounts whose password a
directory (LDAP) checks.

### Second factor

Every account can add a second factor under **Account**, both roles alike:

- **Authenticator app** (TOTP, RFC 6238): after the password, a six-digit
  code from Google Authenticator, Microsoft Authenticator, Aegis, 1Password
  or any other app. The setup shows a QR code and the secret to type by
  hand; the first correct code switches it on. One code opens one session:
  a code that has been used is refused until the next one.
- **Passkeys** (WebAuthn): sign in with the user name and the device's
  fingerprint, face or PIN, no password. A passkey is bound to the host name
  the browser sees in the address bar, so open the dashboard by name and
  keep using that name; an IP address does not work, browsers do not allow
  it. Adding a passkey asks for the current password once, because a passkey
  is a lasting way in. Behind a reverse proxy set `DEELPE_TRUST_PROXY` so the
  name comes from `X-Forwarded-Host`.

The TOTP secret is stored as it is in the database (it has to be, the server
computes the same code as the app); passkeys store only public keys. Someone
who can read the database and crack a password therefore also has the app's
codes — keep backups as private as the CA key.

Under **Settings → Sign-in** an administrator can **require** a second factor
for administrators, for read-only accounts, or both. An account without one
then reaches only its Account page after signing in, until it has set one
up (own password change included); the server enforces this on every
request, not just the interface. An account that has only passkeys is then
refused the password on its own and sent down the passkey route. The switch
for administrators only goes on when the administrator saving it has a
second factor already — otherwise it would lock them out of Settings.

Lost the phone or the device? An administrator resets the second factor
under **Users → Reset 2FA**: app and passkeys are gone, the password stays,
and every open session of that account ends — the lost device is signed out.
Administrators also set a new password there, for any account. Both actions
are in the audit log (`second_factor_reset`, `password_change`).

Failed codes and refused passkeys count towards the same lockout as wrong
passwords: ten failures from one address, one minute pause.

### Single sign-on

Under **System → Single sign-on** an administrator connects an OpenID
Connect provider: Microsoft Entra ID, Okta, Keycloak, Authentik, ADFS, or
anything else with a discovery document. The page shows the redirect URI to
register there (`https://<dashboard>/api/sso/callback`); issuer, client ID
and secret come back from the provider. Once it is set up, the sign-in page
offers "Sign in with single sign-on".

- **Users are added at the provider**, not in the dashboard: whoever is in
  the administrator group or the allowed group gets an account on their
  first sign-in, with the role their group gives (unless **Create an account
  on its first sign-in** is off). An empty allowed group
  lets in nobody but the administrator group; `*` lets in everyone the
  provider lets through, as read only — for Entra ID that is the whole
  tenant, guests and B2B accounts included. An empty administrator group
  makes nobody an administrator this way. Before 0.1.8 an empty allowed group
  let everyone in: accounts created that way stay, and so do their sessions
  while they are used — review the read-only accounts marked as signing in
  through the provider under Users after the update.
- **The role follows the groups on every sign-in.** Moving someone to the
  other group changes the role at their next sign-in.
- **These accounts sign in at the provider only.** A password, code or
  passkey is refused for them, and the provider's MFA replaces the local
  second factor. Removing someone at the provider stops their next sign-in;
  a session still open runs on until it has been unused for 12 hours or the
  account is deleted under Users. The Users page shows these accounts as
  "Single sign-on".
- **A local account is never taken over** by a provider sign-in of the same
  name, and an account is bound to the provider's subject (`sub`), not to
  the name, which can change and be handed on.

Entra ID sends group object IDs, not names: put the IDs in, and add the
groups claim under Token configuration. For a provider whose certificate
comes from your own CA (an on-premises Keycloak or ADFS), paste that CA
under "Provider's CA certificate". A Keycloak to try it against in one
command: `scripts/sso-test-keycloak/setup.sh <dashboard-url> <keycloak-host>`.

Set up single sign-on in the enterprise edition before 2026-09-28? Its
configuration and accounts carry over, but the redirect URI moved from
`/api/enterprise/sso/callback` to `/api/sso/callback`: register the new one
at the provider, or its sign-ins are refused.

An **API key** is a read-only account without a browser: see
[API keys](#api-keys-for-a-siem-or-a-script).

Step by step with firewall, backup, mass rollout, uninstall and moving the
server: [INSTALL.md](INSTALL.md).

## The dashboard pages

The pages carry a heading only; what each one means is here.

**Overview** — the open-alerts count holds denied transfers, hard limits,
deviations and tampering with agents only. New pairs and other observations stay under Alerts → Notices.

**Alerts and notices** — alerts are denied transfers (a strict folder, or a
request the LLM guard refused), hard limits and deviations. Notices are
new pairs and other observations; they do not raise the red counter. The
search covers user, process, folder, target, reason and file names. A click
on a source narrows the list, shift-click selects a range.

Under an expanded alert, **Explain this alert** asks a language model to
summarise the rule, the destination's reputation, the user's week and the agent log in
three paragraphs — for administrators, if AI assistance is switched on; see
"AI assistance". **Investigate** shows administrators findings over everything
the filter matches, without a model.

**Quarantine** — copies out of strict folders that Windows and Linux agents
have set aside. Administrators queue a restore or the permanent removal; the
agent carries it out when it next reports (see "Strict folder").

**Rules** — one protected folder per rule. A relative path such as `GL`
matches every folder of that name on a NAS or file server; an absolute one
such as `/Users/x/GL` or `D:\Shares\GL` only matches there. Workstations
need the full path the machine itself sees, e.g. `\\srv01\GL`, because they
have no share table to resolve a name against; for shares of an enrolled
Windows file server the central server fills it in (see "Windows
workstation").

**Content rules** — what must not leave because of what it says: card
numbers, keywords, regular expressions. See [CONTENT.md](CONTENT.md).

**Guard** — the machines running the LLM guard, with the profile each of its
routes uses, and the profiles themselves: allowed and denied tools, text
rules, rules that only report, limits. A profile reports its findings or
blocks them. Text rules match a literal phrase, at most 32 per profile
including inherited ones, and start in *Report*. If a rule blocks too much,
**Only report for this profile** in its alert switches that one rule to
reporting. Setup and steps:
[HERMES.md](HERMES.md#profiles-from-the-dashboard).

**Agents** — the devices running the service. They report on the configured
interval and pick up their rules while doing so. A certificate lasts two
years; an agent renews its own within the last 30 days, on its next report.
One that stays offline past the expiry cannot connect again and has to be
enrolled anew: revoke the old entry, then delete it (see "Agent
certificates").

A click on a row opens what the device reports, and under it its **log**.
Every agent writes one locally — `C:\ProgramData\deelpe\agent.log` on
Windows, `/var/lib/deelpe/agent.log` on Mac and Linux, one rollover at 4 MB
— and sends the newest lines along with each report. That includes the
lines from a time when nothing got through: a failed report is retried on
every interval, each attempt is logged, and once the central answers again
the backlog arrives with it. So the dashboard shows *why* a device went
quiet, not only that it did. Filter by severity, search the text. The ring
on the device holds the last 1000 lines and the central keeps them for 14
days (fixed, not a setting); the file on the device is the full record.

**Syslog sources** — NAS devices without an agent send their file-access log
over syslog (UDP or TCP, port 514). The server condenses on receipt and drops
the raw line. A source appears by itself with the first packet, marked
"Unconfirmed"; it raises alerts once an administrator clicks "Confirm".

**Users** — administrators may change everything. "Read only" sees the
overview and the alerts but creates, changes and closes nothing (see
"Roles"). The 2FA column shows what each account has set up; "Reset 2FA"
removes it when a device is lost.

**Account** — for everyone: own password, authenticator app, passkeys (see
"Second factor").

**Settings** — apply to the whole central server and every agent. Each change
bumps the configuration generation; agents pick it up on their next report.
Four of the tabs let the central server talk to the outside world, and every
one of them is off from the factory: **Reputation** (AbuseIPDB, asks on its
own once it is on), **Notifications** (SMTP, sends on its own), **Assistant**
(a language model, only on a click) and, under **Interfaces**, the release
source for server and agent updates. Scheduled downloads and rollout each
have a separate switch. See [updating the server](INSTALL.md#updating)
and [publishing a release](INSTALL.md#publishing-a-new-version).

**Single sign-on** — the identity provider (see "Single sign-on").

**Audit log** — every change to the central server, with user and time. Never
deleted.

## Docker

```bash
cp packaging/deelpe-server.env.example .env   # set POSTGRES_PASSWORD, DEELPE_SERVER_NAMES
docker compose up -d --build
docker compose logs server | grep password
```

Dashboard: `https://<server>:8443`.

## Ubuntu/Debian (.deb)

```bash
cargo install cargo-deb
(cd apps/web && npm ci && npm run build)
cargo deb -p deelpe-server
sudo apt install ./target/debian/deelpe-server_*.deb
sudo apt install postgresql-18   # or the package source from postgresql.org
sudo -u postgres psql -c "CREATE USER deelpe PASSWORD 'secret'" -c "CREATE DATABASE deelpe OWNER deelpe"
sudo cp /etc/deelpe-server/env.example /etc/deelpe-server/env && sudo chmod 600 /etc/deelpe-server/env
sudo editor /etc/deelpe-server/env
sudo systemctl enable --now deelpe-server
```

## The agent program comes with the enrollment command

An administrator uploads the installer once — in **Agents → Enroll agent**,
where the dialog offers it whenever nothing is stored yet. From then on the
command shown there does everything on a Windows device: download the program
from this server, check its **SHA-256**, enroll, install the service, start
it. On the Mac it downloads, checks and opens the app; the dialog shows the
enrollment as a second command, for after **Install service…** in the app.

The check is by **checksum, not by certificate**. A freshly installed machine
does not know the central server's own CA yet, and a certificate error in the
middle of a one-liner helps nobody. The checksum comes out of the dashboard —
a channel the administrator already trusts — and it binds the file more
tightly than TLS could. Compare it against your own build before rolling out:
whoever may upload here decides what runs on every machine in the company.

The download runs on the **agent port** (8444) and is authenticated by the
enrollment token in the `X-Deelpe-Token` header; the token is not consumed by
it, only by the enrollment itself.

Two artefacts cover three of the four roles:

| File | Covers |
|---|---|
| `deelpe-winagent.exe` | Windows workstation **and** Windows file server — the role is decided at enrollment (`--endpoint`), not by the file |
| `DLPrevent.zip` | the macOS app bundle; the app installs the `deelpe` service itself |
| `deelpe-linux-amd64`, `deelpe-linux-arm64` | **Linux, updates only.** The bare program, not the `.deb`: agents replace themselves with it. `binaries::platform_for` returns `None` for Linux, so the enrollment command has nothing to download. The first install goes out as a `.deb` through your own channel; only the token and the fingerprint come from here. |

Where the files come from: `scripts/publish-agent.sh` (or
`scripts/release-agent.sh`) for the Windows one, `apps/macos/DeelpeBar/build.sh`
for the Mac one — it writes `build/DLPrevent.zip` ready for the upload, see
`docs/INSTALL.md`, "Into the dashboard" — and `scripts/build-agent-deb.sh`
for Linux, as `dist/deelpe-linux-<arch>`.

The files live in the data directory, not in the database: they are
megabyte-sized blobs, they belong next to the CA and the server certificate,
and an update is a file swap.

## Enrolling an agent

In the dashboard: Agents → "Enroll agent" → label → number of devices and
validity (24 hours unless changed, a year at most) → device → token. The
dialog shows the command, and the token only this once.

On the Mac, in DLPrevent (gear → "Central server"), paste the command shown,
or enter the address (IP or host name is enough, port 8444 is appended),
token and CA fingerprint, then "Connect…", admin password. Or on the command
line:

```bash
sudo deelpe central enroll https://<server>:8444 <token> --ca-sha256 <fingerprint>
```

What happens: the agent fetches `ca.pem` from the server and checks the
fingerprint, generates a key locally, sends a CSR with the token, and gets
its certificate. A token for one device is burned afterwards; with a higher
number under **Devices** it enrolls that many, with none any number until it
expires or is revoked. From then on the service
reports every 30 s (Settings): status, new and updated warnings; it receives
the central rules and takes the absolute paths from them into its protection
list. `sudo deelpe central status` shows the state, `sudo deelpe central
remove` disconnects.

For many machines at once, see the mass rollout chapter in
[INSTALL.md](INSTALL.md#5-mass-rollout): one token covers the whole rollout.

## Strict folder: everything forbidden except the allow list

In a rule (Rules → **Where data may go**), **Strict folder (block all)**
turns the folder into a one-way street: once a process has read from it,
every destination is forbidden unless it is listed under **Allowed
destinations**. Whether the file is uploaded in a browser, sent to an AI
service or pushed away with PowerShell makes no difference — only the
destination counts. Such warnings carry the verdict `denied`, apply from the
very first byte (no 4 KB threshold) and are **never** learned or silenced;
the learning phase does not change that.

An entry is an IP or a network, each with an optional port, or a host name,
one per line:

```
10.0.0.7            # our file server, any port
192.168.10.0/24:445 # SMB in the server segment
203.0.113.9:443     # the company Nextcloud
chatgpt.com         # browser connector only, subdomains included
```

**Host names count only at the browser connector** (see below). The service on
the endpoint has no outbound network access of its own (by design) and cannot
resolve anything; on the network path, put the network behind a link into the
list. An empty list means nothing may leave at all.

### Temporary permissions

Under **Rules → Temporary permissions**, an administrator lets **one device**
send a file, a subfolder or the whole strict folder to destinations of its
own, for 5 minutes to 7 days. A reason is required; giving and ending a
permission are in the audit log. Destinations are written as in the rule, so
host names count only at the browser connector.

- It takes effect with the device's next report, normally within 30 seconds.
  A program that is already caged gets it when it next reads the file.
- **It ends by itself on the device**, offline too, by the device's clock.
  A network cage set up before the end keeps the destination open until the
  program reads from a protected folder again, or opens as usual 60 s after
  the last read. Ending a permission early needs a report.
- Per file it is exact in the browser (Windows, connector). On the network
  path the agent sees a program, not the file it sends. The permission
  counts there only while it covers **everything** the program has read from
  strict folders in the last ten minutes. On Windows a cage holds every
  instance of a program, so a second instance gets the destination as well;
  what it sends from other protected files still raises an alert.
- It opens destinations on the network, nothing else: copies to a USB stick,
  a network drive or another folder are treated as before, and
  [content rules](CONTENT.md) still apply.
- **Linux open guard:** an SFTP client whose address is among the
  destinations also gets through the [open guard](INSTALL.md#guarded-folders)
  of the same rule, next to the clients under **Allow SFTP from**. Enter the
  address or network without a port. Other programs over SSH get through only
  if the rule uses **Allow all programs over SSH from**. The rule need not be
  strict for this. A file the client has already opened stays open when the
  permission ends. Another guard over the same folder still refuses.
- Changing the folder of the rule suspends its permissions. Deleting the rule
  deletes them.
- Needs agent 0.5.3 or newer, for the open guard 0.5.4. An older one ignores
  the permission and keeps blocking.

**Enforce** enables the network cage (Windows workstations, Linux, and Macs
with the network filter enabled in the app) and, on Windows, the browser
connector. The copy setting independently selects Report, Quarantine or
Delete. See [Windows copy actions](INSTALL.md#windows-copy-actions) for
the upgrade behaviour, local NTFS limits and validation status. With
Enforce off, a strict folder still raises alerts.

**The sending process is never terminated.** That used to be what this
checkbox did, and it is gone since 2026-09-09: on that day it killed a user's
`explorer.exe` twice, over 330 and 446 bytes of Microsoft telemetry. A kill
lands after the bytes are already out and takes the open tabs — or the whole
desktop — with it, so it costs work and stops nothing.

**Leaving the folder is forbidden as well, not just sending.** A copy to
local disk, a USB stick or a network drive out of a strict folder is `denied`
too. Windows workstations and Linux have separate copy settings.
The Mac only reports copies.

The folder does not have to be in the agent's protection list as well: a
strict folder is always a protected one. If the rule is switched off or
deleted, the lock disappears with the next report.

## Windows workstation (endpoint agent)

The case it exists for: somebody drags a file from the share into a chat with
an AI service in the browser. **The file server cannot see this.** To it, an
authorised user reads a file — exactly as when opening it in Word; it is the
same event. Lockdown and the emergency brake do not help either: the user is
authorised, and it is one file.

It only becomes visible at the workstation, and that is where the lever is.

```powershell
deelpe-winagent enroll https://<server>:8444 <token> --ca-sha256 <fingerprint> --endpoint
deelpe-winagent service install
deelpe-winagent service start
```

The dashboard prints the matching command: Agents → "Enroll agent" →
**Device: Windows**, **Role: Workstation**. Without `--endpoint` the agent
enrolls as a file server, and the server refuses that for a token made for a
workstation.

The agent uses the same correlator as the Mac: a process that read from a
protected folder counts as touched; if it then sends outward, a warning
appears. The sensors are the event providers built into Windows,
"Kernel-File" and "Kernel-Network" — no driver, no kernel extension. The
service needs LocalSystem or an account in "Performance Log Users".

**Programs are identified by their signature.** The agent checks the
Authenticode signature of the EXE and takes the publisher from the
certificate (`Google LLC`) together with the `OriginalFilename` from the
version resource (`chrome.exe`). The original name is inside the file itself
— renaming `chrome.exe` to `svchost.exe` changes nothing. Programs without a
valid signature count as unknown and are **always** reported and never
learned, exactly as on the Mac. The check does not go out to the network:
revocation lists are not fetched.

**Rule paths must be complete.** On the server a rule may be called `GL` and
matches any share of that name; a workstation has no share table and cannot
resolve it. For the shares of an enrolled Windows file server the central
server sends the finished paths, under the server's short name, long name and
address. For any other share the rule needs the path `\\srv01\GL`, not a
mapped letter such as `G:\GL`: the sensor reports the share behind the letter.
A name that matches none of these shares is not sent to the workstation: the
rule protects nothing there, and **Rules** marks it *Not on workstations*.
Enter the full path then, or limit the rule to the device or NAS it is
meant for.

**What the workstation does not see: share to share.** If somebody copies a
file from `\\srv01\GL` to another share, both paths run through the SMB
redirector in the kernel — the bytes leave under process ID 4 (`System`), not
under the program's. The correlator then sees a touched process with no send
and reports nothing. Measured in the lab on 2026-09-07. What gets reported is
what a program sends itself — the browser upload, the AI service, the script
with its own connection; and that is the case this exists for. The
share-to-share copy is caught by the file server agent instead.

**The copy onto one's own PC.** If somebody drags a file from `\\srv01\GL`
onto the desktop, there is no send to stop — the copier is Explorer. The
sensor therefore passes on the file events of a process that has just read
from a protected folder, including **outside** the protected folders;
otherwise the copy would stay invisible (which is exactly what happened in
the lab on 2026-09-07). It keeps doing so for as long as the correlator holds
the process as touched, plus a minute of lead — `touch_ttl_secs` + 60 s, so
eleven minutes at the default. The sensor must never be the narrower of the
two, or it drops the very copy the correlator is still waiting for
(`Config::sensor_taint_ttl`). If the folder is strict and **Enforce**
is set, the workstation applies its selected action after the write. The
dashboard lists eligible quarantined copies under **Monitoring → Quarantine**.
Only administrators can queue restore and permanent removal.
Tick several copies (Shift-click for a range) to queue them together; ticked
copies hidden by the search or the status filter are left out.

**The rules survive a restart.** The agent writes every rule set it accepts
to `C:\ProgramData\deelpe\state.json` and puts it back in force at start-up
— sensor, network cage and browser connector all stand **before** the first
report goes out. A laptop that boots outside the company network,
or boots while the central server is down, is therefore protected from the
first second, exactly as the Mac service is. Until this was so, such a machine
protected **nothing**: no watched folder, no strict folder, and the browser
connector let every upload through (measured in the lab on 2026-09-09).

The price is deliberate: a stored rule stays in force until the central
server sends a new one. Whoever switches a strict folder off in the dashboard
while the workstation is off has it still in force after switch-on, until the
first report gets through — one report interval at most, and with an
unreachable central server for as long as it stays unreachable. A machine
that was enrolled but has never yet reached the central server has nothing
stored and protects nothing, as before.

One trap that cost a day of searching: event tracing attributes a **cached**
write to the system process (PID 4), not to the copier. The sensor therefore
credits file events to the process that **opened** the handle, not to the one
named in the event header. Without that, a copy to a freshly created folder
went unnoticed while a copy to the desktop happened to work.

### Blocking the browser upload

Everything else on this page reports **after** the bytes are gone. The one
exception is the browser's own content-analysis connector: before an upload,
a paste or a print job the browser asks the agent over a named pipe and
**waits for the verdict**. A file out of a strict folder is refused there
before it moves, the user sees the browser's own block notice, and the
dashboard gets an alert with the destination URL. This is also the only place
where a host name in the allow list works — the browser hands us the URL,
the network path only ever sees an IP.

**Firefox (≥ 137) needs nothing further; Chrome and Edge need an enrollment
token.** `service install` writes the policies, and every service start
writes them again: for Firefox under
`HKLM\SOFTWARE\Policies\Mozilla\Firefox\ContentAnalysis`, for Chrome and Edge
under `HKLM\SOFTWARE\Policies\Google\Chrome` and
`HKLM\SOFTWARE\Policies\Microsoft\Edge`. The browser reads them at start-up,
so a running one has to be restarted once. Chrome and Edge honour the
connector only when they are cloud-managed. Put the token from Chrome Browser
Cloud Management or the Microsoft Edge management service into **Settings →
Interfaces**; the agents pick it up on their next report and write it to the
browser. An empty field removes it again.

So an upload to an AI service **in Chrome or Edge without that token is not
blocked**. It is still reported afterwards, like every other send, and the
copy rules above still apply — but nothing stops it, and the network cage
does not step in either: browsers are deliberately left out of it, because
they belong to this connector. If a strict folder has to hold against a
browser upload, use Firefox or an enrolled Chrome or Edge, and the rest
belongs at the proxy or in `URLBlocklist` by group policy.

One more limit worth knowing: a strict folder can only judge a request that
carries a **file path**. Marking cells in a spreadsheet and pasting them into
a chat window carries text and no path. That is what
[content rules](CONTENT.md) are for: they look at the pasted text, and at
every upload whatever folder it comes from.

### What the user-mode agent cannot do

An adversarial run on 2026-09-07 tried 14 ways out of a strict folder. Six
were caught and the copy deleted (`copy`, `xcopy`, `robocopy`, `Copy-Item`,
`File::Copy`, `Get-Content|Set-Content` — each under the same file name).
**Eight got through**, seven of them still do:

| Way | Why it gets through |
|---|---|
| copy under a **different name** | detection compares file names |
| `type source > target` | the target is opened before the source has been read |
| **ZIP** (`Compress-Archive`) | contents leave under a new name |
| **base64** | likewise, plus a changed format |
| **alternate data stream** | the stream path is not covered |
| `\\127.0.0.1\c$\…` | the write goes through the SMB redirector |
| a target folder starting with a dot | was a Unix rule; since fixed |

The eighth was `move` on the same volume. From 0.5.2 on the agent sees it and
**moves the file back**, under a Delete as well as a Quarantine rule: a moved
file is the only one there is, so it is never deleted. That goes for whole
folders, for Explorer, for a target behind a junction and for a file moved
twice in a row. Worth knowing:

- It takes up to a second, and the file can be read until then. If somebody has
  it open, the agent keeps trying for ten minutes. If the old name is taken by
  then, the file comes back as `name (moved back 1).ext`.
- On a file share the agent acts as the computer account. If that may not write
  there, the alert says why the file was not moved back.
- Deleting in Explorer is a move into the recycle bin and is left alone. An
  upload from there is still found.
- Not seen: a hard link (`mklink /H`), and a move into `AppData`,
  `C:\ProgramData` and the other folders where programs keep their own files.
- A move to **another volume** is a copy followed by a deletion. The agent
  keeps the copy if the original is gone, locked for everybody but
  administrators. Agents up to 0.5.1 deleted it, and the file was lost.

On top of that there is the race: the copy exists for a second or two, and
whoever uploads faster than the agent deletes has the data out.

So, plainly: the user-mode agent **catches carelessness, not intent**. That
belongs in what you tell the customer, not in a footnote.

### Why there is no driver

Closing those paths at the file level takes a kernel minifilter. One was
built and measured in the lab on 2026-09-07 — with it loaded, not a single
byte left the folder — and removed again on 2026-09-09. It only ever loaded
with Secure Boot off and testsigning on, and on the test client it had not
been loaded since the day it was measured, while the agent kept pushing its
policy into a port nobody answered. A blocking layer that is dark and says
nothing about being dark is worse than none. Shipping a real one needs an EV
certificate and Microsoft attestation signing; Azure Trusted Signing does not
cover drivers, and cross-signed drivers lost their default trust in April
2026.

What stops an upload does not need a driver and is unaffected: the browser
connector refuses before the first byte, and the network cage takes the
network from a program that has read from a strict folder.

### Check once before first use

The event providers are part of Windows, but their keywords and field names
are not identical in every release. A run on the real machine tells you
within a minute whether it fits:

```powershell
deelpe-winagent trace --seconds 30 --filter GL
```

Then open a file on the share and upload it somewhere. Both `file` **and**
`net` lines must appear. If one kind does not come, the output names the
place in the code where the keywords are.

## Working through warnings

**Open alerts**, the red counter and **Latest alerts** only take `denied`,
`hard_limit` and `deviation` into account. The default list shows these
alarms.

Under **Alerts → Notices**, `new`, `flagged`, `no_profile`, `known` and
`learning` stay separately accessible. Open, Done and All exist there too.
The separation neither deletes nor closes anything.

"New" means a process/destination pair that has not been learned yet, not a
confirmed attack. Several flows of the same pair can produce several notices.

The API uses `category=alerts` by default. `category=notices` returns
notices, `category=all` both categories. This applies to `GET /api/alerts`
and to filter-based bulk closing with `POST /api/alerts/ack`.

Tick rows (shift-click selects a range) and **Mark done** closes several at
once; **Close all matching** closes everything that matches the chosen
category and the filter in effect — not just the page that is loaded.
Warnings from the learning phase (`verdict: learning`) arrive already done.

If the same pair of process and destination keeps coming back, closing does
not help: the agent reports an unknown pair again on **every** flow. For that
there is **Remember** in the warning row — the agent memorises the pair and
stays quiet from then on, except on a deviation. The button only appears once
"Let the central server silence a pair on an agent" is switched on under
**Settings → Interfaces**; it is off by default, because it changes the
behaviour of a device from here. The instruction does not go out
immediately but waits until the agent next reports.

## Updating agents from the dashboard

**Agents → Updates** holds the agent programs — one row per platform, each
with its checksum and a *Replace* button. The first twelve characters of that checksum are the same value the
agent list shows in the Version column, so you can see at a glance who is
already on it. The list marks every Windows and Linux agent that runs a
different one as **update pending**. A Mac is never marked and never updated from
here: it cannot replace itself.

A program on the server is not yet a program on the devices. When it goes
out is the **rollout plan** (*Agents → Updates → Edit plan*):

| Plan | What happens |
|---|---|
| **By hand** (default) | Nothing until you press *Start now*. |
| **Maintenance window** | Only on the days and between the times you set. A window past midnight counts for the day it starts on. Devices left over follow in the next window. |
| **Once at a time** | From the date you set, for the programs on the server by then. A version fetched later waits for a new date. |
| **Right away** | Every new version, as the devices report in. |

Times are in the server's time zone from the settings, not the device's.
**Pause** stops the plan and withdraws what *Start now* or *Update now* has
ordered but the device has not fetched yet; *Resume* goes on with the plan
only. *Start now* skips the wait for the current programs. The order counts
for those programs: when you put another version on the server, devices that
have not fetched the earlier one wait for the plan again. **Update now** on one device, or above the list for the ones you
ticked, works at any time, whatever the plan says. A plan the server cannot
read sends nothing.

The server decides on every report, so nothing is downloaded to a device
ahead of time. A device that is off during the window updates in the next
one. A device that keeps reporting but still runs the old program 90 seconds
after the order shows as *update not picked up*. An agent tries a program
three times, then again after six hours or after a restart of its service.

The enterprise edition can put a pilot group and an observation time in
front of the plan and stops by itself when devices fail.

Either way the agent fetches the program over the same mTLS connection as
its report, verifies it against the checksum the central announced,
replaces itself and restarts into it.

Do one device with the button first and watch it come back: the plan
replaces the program on **every** Windows and Linux agent. Rollout details, the recovery action a
pre-existing installation needs, and what to do if a new program does not
come up: [INSTALL.md](INSTALL.md).

## Tamper protection

Off by default. **Agents → Protection → Switch on** applies to every Windows
and Linux agent from its next report on. It needs agent 0.5.0 or newer (for the
rules, the commands and a refused stop 0.5.1, for attempts by users without
root 0.5.2); older agents ignore it. On a protected device a local administrator can no longer do these
things in passing:

| | Windows | Linux |
|---|---|---|
| stop the service | the service does not accept a stop | systemd refuses `stop` and `restart` |
| disable or delete it | access denied; start type and program path are put back | `disable` and `mask` are undone |
| kill it | comes back after five seconds, however often | comes back after two seconds, however often |
| replace or delete the program or the credentials | the files are held open | the files are immutable (`chattr +i`), the unit file too |
| uninstall or upgrade it | only with a release | `apt` and `dnf` refuse without a release |
| change the rules on the device | rules changed in `state.json` do not come into force; the last good ones do, also offline | `config.json` and `learned.json` are immutable, and a changed `config.json` is put back |
| weaken it with a command | – | `deelpe watch remove`, `ignore add`, `learn confirm`, `learn remember` and `learn restart` are refused |

**What becomes an alert** (verdict *Tampering*, in the red counter, the email
and the SIEM): the agent was killed, or stopped after all; a lock was taken
off and had to be put back; a program came up that this server did not send;
the protection state is gone; the rules or the learned pairs were changed on
the device; a command that would weaken it was refused; `uninstall`, `central remove` or a package
manager was tried without a release, or a wrong code; a Linux agent or a file
server fell silent without having signed off. Workstations are left out of
that last one: a closed lid looks the same.

**A stop that the operating system turns down** never reaches the agent. It is
an alert all the same, at most one a minute:

- **Linux**: any `systemctl stop` or `restart` of the agent, with the account.
  A program that talks to systemd without `systemctl` is refused, but not
  reported.
- **Windows workstations**: `sc stop`, `Stop-Service` and `Restart-Service`,
  with the account. `net stop` and WMI look first, see that the service cannot
  be stopped and do not try, so there is nothing to report. For this the agent switches on success auditing for *Handle
  Manipulation* and *Other Object Access Events*, which stay on after the
  protection is switched off. A group policy that sets them back wins until the
  agent's next look, a minute later.
- **Windows file servers**: refused, but not reported. That auditing would log
  every handle to an audited share and push the real accesses out of the log.

**Users without root (Linux)** cannot do any of this, protection or not. With
it on, their attempts are alerts too: `systemctl stop`, `restart`, `disable`,
`mask`, `kill` and `freeze` of the agent, and the `deelpe` commands that weaken
it. The alert names the account, and after `sudo` or `su` also the one that
signed in. One user gets one alert of a sort in ten minutes, and on a device
without a connection they can fill at most half of the list, so that a loop
does not hide what root does.

A refused `kill` of the agent is an alert as well, and so is a refused attempt
to open, change or delete a file in `/etc/deelpe`, in `/var/lib/deelpe` or the
program itself. The kernel tells only its audit system about these, so while
the protection is on the agent keeps five rules of its own in it (key
`deelpe-refused` in `auditctl -l`). No `auditd` is needed, and rules of others
are left alone. Know before you switch it on:

- Machines with an audit log get more of it: calls refused with `EPERM` or
  `EACCES` to users who signed in, about any file. The CIS benchmark asks for
  the same rule. Above 600 a minute the agent takes its rules out until the
  next minute, so a loop does not push other records out of the log.
- Ubuntu and Debian start with auditing off. If no `auditd` runs, the agent
  switches it on, and off again when the device is released. Until then the
  kernel log shows audit messages, a few a second at most.
- An `open` takes about a tenth longer while an audit rule exists, whoever set
  it (measured on AlmaLinux 9, ARM64).
- Not reported: a service account without a sign-in that tries a file **in**
  the two folders, 32-bit programs, and anything on a machine whose audit
  rules are locked (`auditctl -e 2`), or that runs `auditd` with auditing off.
  The agent's log then says so. The access is refused all the same.

### Releasing a device

Open the device under **Agents** and press **Release…**. Both ways ask for a
reason and are in the audit log with your name:

- **Maintenance** — from 30 minutes to 24 hours, for a device that is online.
  It opens with its next report and closes by itself. **End now** closes it early.
- **One-time code** — for a device without a connection. It works once, for
  30 minutes, on that one device. There is a new one after it was used, or a
  day after it was shown. On the device, as administrator or root:

  ```
  deelpe-winagent service unlock --code <CODE>      # Windows
  deelpe protection unlock --code <CODE>            # Linux
  ```

There is no password for the whole fleet on purpose: it would be known to
everybody after the third uninstall.

An agent that came from 0.4.0 or older through the dashboard still has the old
package registered, and that one does not ask. `dnf remove` is refused all the
same. `apt remove` ends without an error, but the agent stays, starts at boot
and reports it. Install the package of 0.5.0 or newer once to have `apt` refuse.

Updates **from the dashboard** need no release. Package upgrades, a group
policy script that replaces the program, and `ansible` do. Revoking an agent,
or switching the protection off, takes the locks off as well.

### What it does not do

This is a hurdle and an alarm, not a wall. An administrator can become SYSTEM,
and root is root: whoever knows what they are doing gets the agent off the
machine. Then the alert, or the silence, is what is left. What really helps is
not to give users local administrator rights.

- macOS agents are not covered.
- Local settings in `/etc/deelpe/config.json` (such as `guarded`) can be edited
  only during a release, with a restart of the service before it ends.
- What was learned on Windows is not compared. Alerts that wait for the server
  can still be deleted on the device.
- The browser policies for the upload check are written again at every start
  of the agent, but not watched in between.
- A service access list you had set yourself is replaced by the Windows
  default after a release.
- The codes are stored readable in the database, because the dashboard has to
  show them. Whoever can read the database can release devices.

**When the server is gone for good** and no code is at hand:

```bash
# Linux, as root
rm -f /run/systemd/system/deelpe.service.d/50-tamper-protection.conf
systemctl daemon-reload && systemctl stop deelpe
chattr -i /usr/bin/deelpe /etc/deelpe/*.json /var/lib/deelpe/learned.json /usr/lib/systemd/system/deelpe.service
rm -f /var/lib/deelpe/protection.json
```

On Windows from a SYSTEM prompt (a scheduled task running as SYSTEM, or
`psexec -s`): `sc delete deelpe-winagent`, then
`taskkill /F /IM deelpe-winagent.exe`, then delete both folders.

## IP reputation: is the destination known bad?

An alert names a destination address. Whether that address is a colleague's
Nextcloud or a host that a thousand people have reported for brute-forcing
is not something the alert can say on its own. **Settings → Reputation**
points the central server at [AbuseIPDB](https://www.abuseipdb.com) and puts
the answer in the alert list.

It is **off from the factory** and stays off until two things are true: the
switch is on **and** an API key is stored. Without both, nothing goes out.

**Only the IP address leaves the network** — never a user, a process, a
folder or a file name. The central server does not have file contents at all.
Where that address goes is AbuseIPDB's, and that is the whole of the
decision: one address per lookup, no context with it.

**One key for the whole fleet.** Until 2026-09-08 every Mac asked on its own,
with its own key, its own cache and its own daily budget — the same address
cost ten lookups across ten devices, and the Windows agent had no reputation
at all. Now it is one key, one cache, one budget, and every agent benefits
from what any other one already looked up.

**What the dashboard shows.** The alert list gets a *Reputation* column, and
the expanded row shows country, provider, the number of reports, whether the
address is a Tor exit node, and a link to the report at AbuseIPDB. The
thresholds are theirs: from 25 % suspicious (orange), from 75 % malicious
(red). **Check again** in the expanded row forces a fresh lookup; it costs
one query against the budget and is for administrators only.

**What it does not do:** nothing is blocked, no verdict changes, no alert is
closed. It is a column, not a decision.

### The budget, and how it is spared

The free plan gives 1000 lookups a day, and this is built not to spend them:

- A result is cached for **7 days** in `ip_reputations`. A restart does not
  clear it.
- **Private and reserved addresses are never asked about** — AbuseIPDB does
  not know them, and asking would be a wasted lookup and a leaked internal
  address.
- Only what stands as a destination in the alerts of the **last 30 days** is
  looked up. The `remote` column also carries `volume …` and `copy to …`;
  those are filtered out before anything goes out.
- The worker asks **one address at a time**, about 20 a minute, 300 ms apart.
- **Lookups per day** (`abuseipdb_daily_limit`, 1000 by default) is counted
  from the table, not from memory: restarting the central server does not
  hand you a fresh budget, and does not walk into AbuseIPDB's own block.
- An invalid key or a 429 pauses the worker rather than hammering on. The
  reason stands on the Reputation page.

Addresses nothing has referred to for a multiple of the cache lifetime are
cleaned out with everything else (see the retention job) — otherwise the
cache would be the one table that grows without end.

### An email when a destination is known bad

**Settings → Notifications** has a switch for it: an email when an alert's
destination is known bad, even if the flow itself stayed under every limit.
It reads the cache only, so it never costs a lookup of its own. The alerts it
mails are often *notices* rather than alarms — a link from such an email
finds them anyway, because the link names the alert rather than filtering the
list (see "Email notifications").

## AI assistance: let a model explain an alert

Judging one alert means looking things up. Which rule matched. Whether the
destination address is known bad. What the same user did the rest of the
week. Whether that process turns up on other machines too. What the agent
logged around that minute. Five places, one alert at a time.

**Settings → Assistant** hands that legwork to a language model. In every
expanded alert an **Explain this alert** button appears; the central server gathers
those five things into one dossier, asks the model to summarise it, and
shows three short paragraphs — what happened, why it was flagged, what to
check next.

It **decides nothing**. No verdict changes, no alert is closed, no agent is
instructed. Nothing is asked on its own either: only what somebody clicks.

The button and the explanations under it are for administrators — reading
one included. That looks like one privilege too many, since a finished
explanation costs nothing to read, but the dossier carries up to sixty lines
from an agent's log, and the log itself is administrators-only
(`/api/agents/{id}/log`). Were the explanation readable by everyone, a
read-only account would reach exactly the lines the route responsible for
them refuses — and the summary retells them anyway.

**Investigate** on the Alerts page looks at everything the filter on screen
matches instead of one alert — alerts and notices, open and done; also for
administrators. The findings come from the database, without a model. Only
**AI summary** underneath sends a dossier of them to the model, and the same
dossier asked of the same model again is answered from the database.

### Which model

Any endpoint that speaks the OpenAI chat-completions form, which is what
both realistic choices do. There is no provider setting, only a base URL —
**without** `/chat/completions`, the server appends that.

| | Base URL | API key |
|---|---|---|
| **Ollama** in your own network | `http://<host>:11434/v1` | none |
| **Infomaniak AI Tools** | `https://api.infomaniak.com/2/ai/<product_id>/openai/v1` | your API token |

For Ollama, the model is what `ollama list` shows on that machine, e.g.
`llama3.1:8b`. Get the Infomaniak `product_id` from `GET /1/ai`; the models
that endpoint offers come from `GET /2/ai/<product_id>/openai/v1/models`.

**Test connection** on the same page checks base URL, key and model name in
one go. It sends no alert data — just the word "ready". It uses the *saved*
settings, so save first.

A slow local model is normal: on a machine without a GPU one explanation
takes about a minute. The server waits up to three.

### What leaves this network, and where it goes

The dossier holds alert metadata: user name, process, folder and file
*names*, destination address, the rule, and the agent's log lines around the
event. **Never file contents** — the central server does not have them.

Where that goes is decided by the base URL alone:

- **Ollama in your own network:** nothing leaves the house.
- **Infomaniak:** the dossier leaves this network. The provider states the
  data stays in Switzerland and is not used to train third-party models.
- **Anything else** is your own call. Reading this kind of metadata is
  precisely what this tool exists to prevent elsewhere.

The status panel says which of the two you have: a private IP address or
`localhost` is marked *stays in your network*, everything else *leaves the
network* — any other host name too, even one inside your own network.

Every dossier is stored word for word next to the answer it produced, and
can be read back under **What was sent to the model** in the alert. Every
explanation is also written to the audit log with the endpoint it went to.
The question "what exactly went out?" has an answer in this tool.

Two brakes: the master switch is off from the factory, and **Questions
per day** (50 by default) stops the day once that many were asked for.
Asking the same alert again counts again — it costs again, and so do an
**AI summary** that goes to the model and **Test connection**. The count comes from the audit log, so restarting the
server does not reset it.

Changing the base URL to a **different host**, port or scheme drops the stored API key. A key
belongs to the service it was issued for; without this, saving a new address
would send your Infomaniak token to whatever now stands there, while the form
still said only "A key is stored".

### What it is not

The model reads a dossier and writes prose. It has no other source, it is
told to invent nothing and to say when the dossier does not answer
something — but a model that gets it wrong will still sound certain. The
chain, the raw data and the agent log stay under the same alert. The
summary is the fast way in, not the evidence.

## Agent certificates

An agent certificate is valid for 730 days. The agent renews it itself: if
expiry is closer than 30 days, it generates a new key on its next report and
has a new certificate signed over the existing connection (`/agent/renew`).
No token is needed — the connection already identifies the agent. Renewal
happens after every round in which the connection stood, not only once the
central server also accepted the report: otherwise a permanently rejected
report would use up the window.

The fingerprint the agent presented stays valid for a week afterwards. That
is the way back for a device that loses the answer or cannot store it: it
comes back in with the old certificate and tries again, repeatedly if need
be.

**Once the certificate has expired, that is the end.** The handshake itself
fails and no request gets through any more — not even the renewal. The device
then shows as "expired" in the list; otherwise the central server could not
tell it apart from a switched-off machine. The way back is a fresh enrollment
with a new token; revoke and delete the old entry afterwards.

For that, a device has to have been out of contact for the whole of the last
30 days before expiry — anything reporting regularly renews in that window.

## Revoking and deleting an agent

"Revoke" locks the certificate out: the agent cannot get in any more, the
entry stays. Only then does "Delete" appear and clear it away for good. Two
steps, so the list keeps showing whether a device was deliberately retired or
merely tidied up.

What stays on deletion: **the warnings.** They are the record and carry the
device name in the row itself, so they stay readable. What goes with it:
rules that applied only to this device, its access counts, its log and its
entries on the Quarantine page.

## NAS over syslog

Sources appear automatically with the first packet (sender address), but
**unconfirmed**: their lines are counted, nothing more — no access counts, no
alerts — until an administrator clicks **Confirm** on the Sources page (it
takes effect within 30 seconds). Sources that existed before the update
(migration 0020) stay confirmed. A new source takes the host name from the
syslog header, unless another source already carries that name: then it is
listed under its address. At most 100 sources wait for confirmation at a
time; beyond that, lines from new addresses are dropped (logged once a
minute) until you confirm or delete the waiting ones. What the
parser does not understand counts as "Not understood" (Sources page). Note
for Docker Desktop (Mac/Windows): there all packets arrive with the address
of the Docker gateway (e.g. 192.168.65.1), so several NAS boxes fall into one
source. On Linux with Docker, or as a .deb, the real address is preserved.

**Syslog is unauthenticated.** Sources are recognised by sender address
alone, and UDP packets can be forged: anyone who reaches the network can
invent accesses and raise warnings. Confirmation only stops a *new*
address from raising alerts; a forged packet carrying a confirmed source's
address still counts. So make the syslog port reachable only on the internal
network (firewall, separate VLAN), never from the internet. Agents are
unaffected: they need a client certificate.

Ceilings on the receiver: a line longer than 16 KiB is dropped (over TCP it
closes the connection), a TCP connection without a line for 15 minutes is
closed, at most 256 TCP connections are open at once (more are closed right
away), and one source follows at most 50,000 (user, rule) pairs. A full
receive queue drops UDP lines and says so in the log. If the receiver ever stops on its
own, it is started again within five seconds with an error in the log.

If you have no syslog source, switch the receiver off entirely under
**Settings → Interfaces**: then the port is not bound, not merely silent.
That takes effect within seconds, without a restart.

- **Synology DSM:** Log Center → Log Sending → server, port 514, BSD format.
  Control Panel → File Services → SMB → Advanced → enable the transfer log
  (read, download).
- **QNAP:** QuLog Center → Log Sending → syslog server. Enable the SMB
  connection log.
- **TrueNAS / Samba:** `vfs objects = full_audit`, `full_audit:success = open
  pread`, `full_audit:prefix = %u|%I|%m|%S`, forward syslog.

Create a rule: Rules → Path `GL` (relative: matches any folder named "GL") or
`/volume1/GL` (absolute). Hard limit: distinct files per user and window.
After the learning phase (Settings) the baseline reports as well.

## API keys for a SIEM or a script

A SIEM or a cron job that wants the alerts has no browser and no session
cookie. Settings → Interfaces → **API keys** creates a key for it.

- A key is **read only**, and narrower than a read-only account: it reaches
  exactly `/api/me`, `/api/overview`, `/api/alerts` and `/api/counts`. It
  cannot close an alert, change a rule, read the audit log, or fetch the agent
  installer from `/api/binaries` — that one asks only for a signed-in account,
  not an administrator, so the key is held to an explicit list of paths rather
  than to the role alone. A route not on that list is shut to keys until
  someone puts it there.
- The key is shown **once**, at creation. Only its SHA-256 is stored; a lost
  key is replaced, not recovered.
- Validity in days, or `0` for a key that does not expire. Expired keys stay
  in the list, marked, and are refused.
- **Master switch:** Settings → Interfaces → *API keys*. It is **off** from
  the factory, and switching it off refuses every key at once without
  deleting anything — the way to shut all integrations out in one step and
  let them back in later. A key is checked only while it is on.
- Creating and deleting a key is in the audit log; the list shows when each
  key was last used.

```bash
curl -s --cacert ca.pem -H "Authorization: Bearer dlp_…" \
  'https://central:8443/api/alerts?open=true&limit=50'
```

Keys can also be managed with a browser session (administrator):
`GET /api/keys` lists them without the secret, `POST /api/keys` with
`{"label": "siem", "days": 365}` (label 1–64 characters, days 0–3650, 0 =
never expires) answers once with the field `key`, `DELETE /api/keys/{id}`
removes one.

**Wazuh** (4.x and 5.0): a ready-made fetch script and rules are in
[integrations/wazuh](../integrations/wazuh/README.md).

## Email notifications

Nobody sits in front of the dashboard at three in the morning. Settings →
**Notifications** points the central server at an SMTP server and says what
is worth waking someone for.

Any server does: a hosted mailbox on port 587 with STARTTLS, an SMTPS relay
on 465, or a mail bridge running on the same machine on `127.0.0.1:1025`.
Pick the transport security to match — **none** belongs to a relay on this
very machine and nowhere else, because it puts the password on the wire in
the clear. Leave the username empty for a house relay that accepts mail
without signing in. The password is stored on the server and never sent back
to the browser, like the AbuseIPDB key.

Three things trigger an email, each its own switch:

- **Alerts** — forbidden destination, hard limit, deviation from the
  baseline, tampering with an agent. The same four the overview counts, so the email says what the
  red number says. A harmless alert that turns into one of them later is
  mailed then.
- **An agent stops reporting** — no report for *An agent counts as down
  after* (default 10 minutes). This is the one nothing else tells you: a
  silent agent looks exactly like a quiet day. One email when a device falls
  out, one when it comes back, not one a minute in between. The agent list
  colours earlier, after three missed reports; a colour wakes nobody and an
  email does, so the email is the more patient of the two. Raise it if
  laptops going to sleep keep sending you down-and-up pairs.
- **A destination with a bad reputation** (off by default) — the target
  address is known bad at AbuseIPDB, from the score in *Bad from a score of*
  (default 50), even if the flow itself stayed under every limit. Needs IP
  reputation switched on (see Settings → Reputation); only the cache is read,
  so this never costs a lookup of its own.

**One email per window, not one per event.** *Collect for* (default 5
minutes) is both the digest window and the rate limit: a mass copy that
raises two hundred alerts costs one email listing them, not two hundred.
Endpoint alerts with the same device, user, process, verdict and path share one entry that
names up to three of their destinations. At most 50 entries are listed, the
rest are counted. An LLM guard alert says what was found, by which rules, how
often it was seen and refused, and the model, route and profile where known.
The window survives a
restart of the central server (it is kept in `settings`, not in memory), so
restarting does not release a held-back email early.

**An attempted upload does not wait.** It is the one case where an hour
between seen and read is an hour too many: the file is on its way to an
outside service. Such an alert sends on the next sweep (within a minute) and
takes everything else that is pending along with it, rather than sending a
second email shortly after. The subject leads with it. Recognised by the
destination — `upload to <URL>`, the form only the browser connector
produces; an ordinary outbound connection is an address and a port and keeps
collecting. A mass upload of two hundred files still costs one email, because
the worker only looks once a minute. Every email goes out
as text and as HTML, so a client without HTML shows the same thing.

**Time zone** (Settings → General) is an IANA name such as `Europe/Zurich`;
the default is `UTC`.
It governs the emails **and** every time the dashboard shows. Until
2026-09-09 the dashboard quietly used the zone of the browser looking at it —
right as long as that machine's clock is right, and unprovable the moment two
people read the same alert at two desks and see two different times. One
setting, one answer, for everybody. Summer and winter time follow from the
name, which is why this is a zone and not an offset. The abbreviation is
printed next to every time (`16:01 CEST`), because a bare clock time is
worthless as evidence when nobody can tell what it means. The dashboard picks
the value up at load, so reload after changing it.

**Dashboard address** is the only way the central server can put links in the
email — it does not know under which name you reach it. Leave it empty and
the email carries no links.

With it set, "Open alert" under every alert leads to **that** alert:
`/alerts?alert=<id>` opens the list showing only that one, unfolded, whatever
its state — an alert someone acknowledged in the meantime is still what the
link points at, so an email from yesterday does not land on "Nothing found".
The list filters on the identifier, not on the search box: a search for `1`
also finds 17 and every name with a one in it. A named row also beats the
category — the reputation trigger mails alerts whose verdict is a *notice*,
and the link has to find those too. "Clear filters", or the other category
tab, brings the whole list back.

**Save and send a test email** uses the *saved* settings, so it saves first
and then sends. What comes back is the mail server's own answer
("authentication failed", "connection refused"), and it is written to the
audit log as `notification_test`.

What has already been reported is remembered in the database, not in memory:
restarting the central server neither repeats an email nor swallows one. The
mark is set **after** a successful send — a mail server that refuses costs a
retry on the next pass, never a lost message.

## HTTP API

Everything the dashboard does goes through `/api/…` with the session cookie;
the four read paths above also take an API key. Administrator-only routes
are marked *(admin)*. Bodies and responses are JSON.

| Route | Purpose |
|---|---|
| `POST /api/login`, `POST /api/logout`, `GET /api/me` | session; login takes `{"name","password"}` and answers with the account, with `{"totp": token}` when a code is still needed, or with `{"passkey": true}` when the role requires a second factor and the account has only passkeys; ten failures lock the source IP for a minute |
| `POST /api/login/totp` | second step: `{"token","code"}` |
| `POST /api/login/passkey`, `POST /api/login/passkey/finish` | passkey sign-in: `{"name"}` gives a WebAuthn challenge; finish takes `{"name","credential"}` (the browser's `PublicKeyCredential.toJSON()`) |
| `GET /api/account` | own second factor: `totp_enabled`, `passkeys` |
| `POST /api/account/totp`, `POST /api/account/totp/enable`, `DELETE /api/account/totp` | authenticator app: start (secret, otpauth URL, QR as SVG), confirm with `{"code"}`, turn off |
| `POST /api/account/passkeys`, `POST /api/account/passkeys/finish`, `DELETE /api/account/passkeys/{id}` | passkeys: start with `{"password"}`, finish with `{"label","credential"}`, remove |
| `GET /api/overview`, `GET /api/counts` | dashboard tiles, reads per folder |
| `GET /api/alerts` | alerts; `id`, `category`, `open`, `verdict`, `kind`, `agent`/`source`/`origin`, `rep`, `hours`, `q` text filter; `sort`, `dir`, `limit`, `offset` |
| `GET /api/alerts/count` | how many alerts the same filter matches, counted up to 10,000 |
| `GET /api/investigate`, `POST /api/investigate/summary` | findings over everything the same filter matches, open or done; have the model summarise them *(admin)* |
| `POST /api/alerts/{id}/ack`, `POST /api/alerts/ack` | close one alert, or the listed `ids`, or with `all` every alert matching the filter *(admin)* |
| `POST /api/alerts/{id}/learn` | an endpoint alert's pair: `{"action":"remember"}` marks it as known, `{"action":"flag"}` always reports it *(admin)* |
| `GET /api/alerts/{id}/explain` | the stored explanation of an alert, or `null` *(admin: the dossier quotes the agent log)* |
| `POST /api/alerts/{id}/explain` | gather the dossier, ask the model, store the answer *(admin)* |
| `GET /api/assist`, `POST /api/assist/test` | state of the AI assistance; test the endpoint without sending alert data *(admin)* |
| `GET /api/reputation` | IP reputation: whether it is active, what today's budget has left, and the cached verdict for the addresses in `ips` (comma-separated, at most 500) |
| `POST /api/reputation/{ip}` | look this address up again — costs one query against the daily budget *(admin)* |
| `GET/POST /api/rules`, `PUT/DELETE /api/rules/{id}` | folder rules *(admin)* |
| `GET /api/guard` | LLM guard: the profiles, and every machine with a guard, what it is to run and what it runs *(admin)* |
| `POST/PUT/DELETE /api/guard/profiles/{name}` | create, change, remove a guard profile; `PUT` also takes `{"report_only_rule": "…"}` to switch a single rule to report *(admin)* |
| `PUT /api/guard/hosts/{agent}` | which profile the routes of this machine's guard get: `{"default","routes"}` *(admin)* |
| `GET /api/quarantine`, `POST /api/quarantine/{agent}/{entry}` | quarantined copies; order a restore or delete with `{"revision","action"}` *(admin)* |
| `GET /api/agents`, `GET /api/groups`, `GET /api/agents/{id}/log` | agents; AD groups seen; agent log *(admin)* |
| `POST /api/agents/{id}/finish-learning`, `POST /api/agents/finish-learning` | end the learning phase of one agent, or of every endpoint agent still in it *(admin)* |
| `POST /api/agents/bulk` | `finish_learning`, `update`, `revoke` or `delete` for the agents in `ids` *(admin)* |
| `POST /api/agents/{id}/update` | order this one agent to fetch the stored program on its next report *(admin)* |
| `GET`/`PUT /api/protection` | tamper protection on or off: `{"enabled"}` *(admin)* |
| `POST`/`DELETE /api/agents/{id}/maintenance` | release a protected agent: `{"minutes","reason"}`, 5 to 1440; end it early *(admin)* |
| `POST /api/agents/{id}/release-code` | its one-time code: `{"reason"}` *(admin)* |
| `GET /api/release`, `POST /api/release/check`, `POST /api/release/fetch` | the configured release source and what it last saw; look now; download, verify the signature and store *(admin)* |
| `DELETE /api/agents/{id}`, `DELETE /api/agents/{id}/delete` | revoke certificate; delete the record *(admin)* |
| `GET /api/sources`, `PUT/DELETE /api/sources/{id}` | syslog sources *(admin)* |
| `GET/POST /api/tokens`, `DELETE /api/tokens/{id}` | enrollment tokens *(admin)* |
| `GET/POST /api/users`, `DELETE /api/users/{id}`, `POST /api/users/{id}/password`, `DELETE /api/users/{id}/second-factor` | dashboard accounts; new password; reset second factor *(admin; everyone may change their own password, with `old_password`)* |
| `GET/POST /api/keys`, `DELETE /api/keys/{id}` | API keys *(admin)* |
| `GET/PUT /api/settings` | settings *(admin)* |
| `GET /api/notifications`, `POST /api/notifications/test` | state of the email sending; send a test email *(admin)* |
| `GET /api/audit` | audit log *(admin)* |
| `GET/PUT /api/sso`, `POST /api/sso/test` | single sign-on: the provider's configuration (the secret is written, never read back) and a check of its discovery document *(admin)* |
| `GET /api/sso/available`, `GET /api/sso/start`, `GET /api/sso/callback` | the sign-in through the provider: whether it is set up, off to the provider, back from it (public) |
| `GET /api/binaries`, `GET/POST/DELETE /api/binaries/{platform}` | agent installers: list; download, upload, remove *(upload/remove: admin)* |

The agent port (8444) speaks a separate, smaller protocol: `GET /agent/ca`
(the CA, no authentication), `POST /agent/enroll` (token in, one use counted, client
certificate out), `GET /agent/binary/{platform}` (the installer, checked by
the enrollment command against its SHA-256; needs a valid enrollment token in
the `X-Deelpe-Token` header), and with client certificate
`POST /agent/report`, `POST /agent/renew`, `POST /agent/quarantine` and
`GET /agent/binary` (the program for an update). The wire format is pinned in
`crates/deelpe-server/tests/central_wire.rs`.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `DEELPE_DATABASE_URL` | – | Postgres connection (required). The server keeps a pool of up to **50** connections; Postgres allows 100 in its default configuration, so a second instance during an update or a hosted plan with a low connection limit needs `max_connections` checked first. |
| `DEELPE_DATA_DIR` | `/var/lib/deelpe-server` | CA, certificates, agent installers |
| `DEELPE_UI_ADDR` | `0.0.0.0:8443` | dashboard |
| `DEELPE_AGENT_ADDR` | `0.0.0.0:8444` | agents |
| `DEELPE_SYSLOG_ADDR` | `0.0.0.0:5514` | syslog (UDP+TCP) |
| `DEELPE_SERVER_NAMES` | `localhost,127.0.0.1` | names in the server certificate |
| `DEELPE_TRUST_PROXY` | `false` | behind a reverse proxy: client address from `X-Forwarded-For`, host name from `X-Forwarded-Host` (lockout, origin check, passkeys, enrollment command), and the session cookie keeps `Secure`. Only with a real proxy in front, otherwise the headers can be forged. Setup: [INSTALL.md](INSTALL.md) |
| `DEELPE_UI_HTTP` | `false` | dashboard without TLS (behind a proxy) |
| `DEELPE_LOG` | `info,sqlx=warn` | log filter |

## Development

The HTTP regression tests need `DATABASE_URL` pointing at a **development
Postgres** with the `CREATEDB` right. SQLx creates an isolated database with
migrations per test. Do not use a production database.

```bash
# Set DATABASE_URL from the local test environment; do not store it in the repo.
cargo test --workspace
cargo check --workspace --all-targets
(cd apps/web && npm test && npx tsc --noEmit && npm run build)
```

```bash
docker run -d --name deelpe-pg -e POSTGRES_PASSWORD=deelpe -e POSTGRES_USER=deelpe -e POSTGRES_DB=deelpe -p 127.0.0.1:5433:5432 postgres:18
DEELPE_DATABASE_URL=postgres://deelpe:deelpe@127.0.0.1:5433/deelpe DEELPE_DATA_DIR=/tmp/deelpe-srv \
  DEELPE_UI_ADDR=127.0.0.1:18443 DEELPE_AGENT_ADDR=127.0.0.1:18444 DEELPE_SYSLOG_ADDR=127.0.0.1:15514 cargo run -p deelpe-server
(cd apps/web && npm run dev)   # Vite with a proxy to 18443
```

Test line: `printf '<14>Sep  6 10:00:01 NAS01 WinFileService Event: read, Path: /volume1/GL/x.docx, File/Folder: File, Size: 1 MB, User: hans, IP: 10.0.0.5\n' | nc -u -w0 127.0.0.1 15514`

