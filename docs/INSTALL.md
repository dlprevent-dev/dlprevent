# Operations: install, roll out, uninstall, move

What this covers: how much machine the whole thing takes, setting up the
central server on a production Linux box, connecting the agents on macOS,
Windows and Linux, rolling them out to many machines at once, removing everything
cleanly again, and what to do when the central server changes address.

What the tool detects and how, is in the [README](../README.md); dashboard,
rules and syslog are in [docs/SERVER.md](SERVER.md).

## Overview

| Role | Software | Runs as | Ports |
|---|---|---|---|
| Central server | `deelpe-server` + Postgres 18+ | systemd or Docker, Linux | inbound 8443 (dashboard), 8444 (agents), 514 (syslog) |
| Mac workstation | `DLPrevent.app` + `deelpe` service | LaunchDaemon (root) | outbound to 8444 only |
| Windows workstation / file server | `deelpe-winagent.exe` | Windows service | outbound to 8444 only |
| Linux machine | `deelpe` (`.deb` or RPM) | systemd service (root) | outbound to 8444 only |

Agents always open the connection themselves. The central server never calls
an agent; it needs no route into the client network.

Where the data lives — this is also the checklist for uninstalling:

| Role | Paths |
|---|---|
| Central server | `DEELPE_DATA_DIR` (default `/var/lib/deelpe-server`: `ca.pem`, `ca.key`, `server.pem`, `server.key`, `agents/` with the installers the enrollment command hands out), Postgres database `deelpe`, `/etc/deelpe-server/env` |
| Mac | `/usr/local/bin/deelpe`, `/Library/LaunchDaemons/ch.deelpe.daemon.plist`, `~/Library/LaunchAgents/ch.deelpe.bar.plist`, `/etc/deelpe/` (`config.json`, `central.json`), `/var/lib/deelpe/` (warnings, state, learning phase, `agent.log`), `/var/log/deelpe.log`, `/var/run/deelpe.sock`, `/Applications/DLPrevent.app` |
| Linux | `/usr/bin/deelpe`, `/lib/systemd/system/deelpe.service`, `/etc/deelpe/` (`config.json`, `central.json`), `/var/lib/deelpe/` (warnings, state, learning phase, `agent.log`, `quarantine/` with retained copies), `/var/run/deelpe.sock` |
| Windows | the EXE (recommended `C:\Program Files\deelpe\`), service `deelpe-winagent`, `C:\ProgramData\deelpe\` (`central.json`, `state.json`, `agent.log`, `agent.log.1`, `quarantine\` with retained copies), registry key `HKLM\SOFTWARE\Policies\Mozilla\Firefox\ContentAnalysis`, connector and enrollment token values under `HKLM\SOFTWARE\Policies\Google\Chrome` and `HKLM\SOFTWARE\Policies\Microsoft\Edge` |

---

## What the machines need

Measured on the lab installation (3 agents, Docker Compose, Postgres 18);
the per-warning figure is what the extrapolation below rests on.

| Role | CPU | RAM | Disk |
|---|---|---|---|
| Central server, up to ~200 agents | 2 cores | 4 GB | 20 GB + database (see below) |
| Central server, beyond that | 4 cores | 8 GB | 40 GB + database |
| Build machine (once, for Docker or the `.deb`) | 4 cores | 8 GB | 25 GB free |
| Mac workstation | — | ~90 MB | ~200 MB |
| Windows workstation / file server | — | ~20 MB | ~100 MB |

The server is small and stays small: the binary is 7 MB, the process sits at
about 30 MB, Postgres at about 110 MB. An agent sends one report every 30
seconds (`report_interval_secs`, adjustable from 10 to 3600), so 200 agents
make roughly 7 small requests per second — the CPU line above is headroom,
not need. The Windows service used 0.4 seconds of CPU in 8 minutes of
running, well under a tenth of one core.

**Disk is what grows, and only through the database.** Everything else is
fixed: `DEELPE_DATA_DIR` holds the CA, the server certificate and the agent
installers — a few megabytes plus up to 64 MB per uploaded installer. Under
Docker, the two images take about 850 MB.

A warning costs about **2.5 KB** in the database, indexes included, and lives
for **730 days** by default (`alert_retain_days`, Settings). So:

```
agents × warnings per agent per day × 2.5 KB × retention days
```

200 agents at 10 warnings a day come to roughly 3.6 GB over the full two
years. The other tables clean themselves up long before they matter: the
agent log (about 0.45 KB per line) after 14 days, the access counts after 30.
If the estimate comes out uncomfortable, shorten the retention rather than
buying disk — but check first whether the warnings are needed as evidence.
The open-source server keeps them for at most ten years (3650 days); the
enterprise edition allows longer, for a company that has to keep its record
for ten years or more.

**The build machine is not the server.** Building needs Rust and Node and
about 25 GB: `target/release` alone is 1.2 GB, the rest is the crate registry
and Docker's layer cache. A development checkout that also carries the debug
build and the Windows target needs about 20 GB in `target/` by itself. None
of that has to exist on the production server — put the `.deb` or the image
together elsewhere and carry it over.

**Postgres 18 or newer** on the server, and it does not need tuning; the
stock configuration handles this load. Linux with systemd for the `.deb`
(the unit uses `StateDirectory` and `CAP_NET_BIND_SERVICE`), or Docker with
the Compose plugin.

---

## 1. Central server on production Linux

### Decide first: under which name is the server reachable?

These names go into the server certificate (`DEELPE_SERVER_NAMES`), and
agents connect under exactly one of them. **Use a DNS name, not an IP**
(`dlp.company.local`). A DNS name can be repointed later; an IP baked into
the certificate and into every agent configuration cannot — see chapter 6.

Every name and address under which browsers *or* agents reach the server
belongs in the list, comma-separated. More does no harm.

### Option A: Docker Compose (recommended)

Needs Docker with the Compose plugin on the server. Compose brings Postgres
along. The default builds locally. To use the published server image instead,
see [Updating](#updating).

```bash
git clone <repo> /opt/dlp && cd /opt/dlp
cp packaging/deelpe-server.env.example .env
```

For Compose, three lines in `.env` are enough — the other active lines of the
template apply to option B and are ignored here (Compose sets the database
URL itself):

```
POSTGRES_PASSWORD=<long random password>
DEELPE_SERVER_NAMES=dlp.company.local,10.0.0.10
DEELPE_LOG=info,sqlx=warn
```

```bash
docker compose up -d --build
docker compose logs server | grep -i password     # initial password for 'admin'
```

Compose binds 8443, 8444 and 514/udp plus 514/tcp (5514 inside the
container) and creates two named volumes: `dlp_db` (database) and
`dlp_server` (CA, certificates and agent installers).

### Option B: .deb with systemd

Building needs Rust and Node — not necessarily on the production server. On
the **build machine**:

```bash
cargo install cargo-deb
(cd apps/web && npm ci && npm run build)   # the interface is embedded into the binary
cargo deb -p deelpe-server                 # → target/debian/deelpe-server_*.deb
```

On the **production server**:

```bash
sudo apt install postgresql-18             # or the package source from postgresql.org
sudo -u postgres psql -c "CREATE USER deelpe PASSWORD '<password>'" \
                      -c "CREATE DATABASE deelpe OWNER deelpe"
sudo apt install ./deelpe-server_*.deb
sudo cp /etc/deelpe-server/env.example /etc/deelpe-server/env
sudo chmod 600 /etc/deelpe-server/env
sudo editor /etc/deelpe-server/env
```

At minimum, in that file:

```
DEELPE_DATABASE_URL=postgres://deelpe:<password>@localhost/deelpe
DEELPE_SERVER_NAMES=dlp.company.local,10.0.0.10
DEELPE_SYSLOG_ADDR=0.0.0.0:514
```

Port 514 works without root: the unit carries `CAP_NET_BIND_SERVICE`. The
service runs as user `deelpe-server`, and systemd creates its data directory
as a `StateDirectory` (`/var/lib/deelpe-server`, 0700).

```bash
sudo systemctl enable --now deelpe-server
sudo journalctl -u deelpe-server | grep -i password    # initial password for 'admin'
```

### After the first start

1. Open the dashboard at `https://<server>:8443`, sign in as `admin` with the
   password from the log, and change it immediately under **Users →
   Password**. Create further users there (role *Administrator* or *Read only*).
2. **Make the CA known to the browser**, otherwise it warns on every visit.
   Fetch the CA and check the fingerprint against the dashboard (Agents →
   Enroll agent):

   ```bash
   curl -k https://<server>:8444/agent/ca > deelpe-ca.pem
   openssl x509 -in deelpe-ca.pem -noout -fingerprint -sha256
   ```

   Distribute that file into the trusted root certificates by group policy or
   MDM. Alternatively put a reverse proxy with a publicly trusted certificate
   in front of the dashboard — see *Behind a reverse proxy* below.
3. **Upload the agent installers** under Agents → Enroll agent (the dialog
   offers it when nothing is stored yet). From then on the enrollment command
   fetches the program onto the device itself, instead of somebody carrying
   the file around. See chapter 5.
4. Firewall: 8443 to the administration networks, 8444 to the agent networks,
   514 **internal only**. Syslog is unauthenticated and the sender address
   can be forged. Which networks those are is a segmentation decision, and it
   is yours — see [Scope, limits and your obligations](../README.md#scope-limits-and-your-obligations).

### Behind a reverse proxy

Only the **dashboard** goes behind a proxy. The agent port 8444 speaks mTLS
and terminates the client certificate in the server itself; syslog on 514 is
not HTTP. Both stay reachable directly, or pass through as a TCP stream.

The dashboard has to sit at the **root of its own (sub)domain**. A subpath
(`https://proxy/dlp/`) does not work: the interface fetches `/api/…` and its
assets from the root.

```nginx
server {
  listen 443 ssl;
  server_name dlp.company.local;
  client_max_body_size 128m;            # agent installers: the server takes 64 MB

  location / {
    proxy_pass https://127.0.0.1:8443;  # leave the dashboard's own TLS on
    proxy_ssl_verify off;               # its certificate comes from the built-in CA
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Host $http_host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_read_timeout 300s;            # AI assistance: a local model may need minutes
  }
}
```

Then, in the server environment — `.env` next to `docker-compose.yml`, or
`/etc/deelpe-server/env` for the `.deb`:

```
DEELPE_TRUST_PROXY=true
```

Switch that on **only** when a proxy really sits in front. Without one,
anyone dodges the lockout after failed logins with a forged header.

What the three headers are for — all three, or something breaks:

| Header | Without it |
|---|---|
| `Host` / `X-Forwarded-Host` (`$http_host`, with the port) | writing requests get 403 (origin check), passkeys stop working, and the enrollment command shows the wrong host name |
| `X-Forwarded-For` | every user shares the proxy address, and with it the lockout |

`$http_host`, not `$host`: the check compares the browser's `Origin` verbatim,
including a non-standard port.

Two further points:

- **Passkeys need a DNS name** at the proxy, not an IP, and the name has to
  stay — it is the key's identity. Same for the server certificate list
  (`DEELPE_SERVER_NAMES`). A key is bound to the address it was registered
  under: whoever then opens the dashboard by IP is not offered it and signs in
  with a password, or registers a second key under that address.
- The **enrollment command** (Agents → Enroll agent) builds its URL from the
  name in the address bar plus port 8444. If the proxy runs on a different
  machine than the server, that name has to resolve to the server for the
  agents as well — or correct the host name in the command by hand.
  Shortcut for a lab where only the IP resolves: open the dashboard directly
  under `https://<ip>:8443`, past the proxy, and the command comes out with
  the IP already in it. The IP has to be in `DEELPE_SERVER_NAMES` for that —
  enrolment verifies the certificate against the CA.

`DEELPE_UI_HTTP=true` serves the dashboard as plain HTTP for the proxy to
pick up. It saves the proxy the `proxy_ssl_verify off`, and costs nothing as
long as proxy and server share a machine — the session cookie keeps its
`Secure` flag either way once `DEELPE_TRUST_PROXY` is on.

### Backup

Two things, and the first matters more:

- **`DEELPE_DATA_DIR`** — it holds `ca.key`. If the CA is gone, every agent
  certificate is worthless and **all** devices have to be enrolled again. The
  file never changes; backing it up once is enough.
- **The database** — warnings, rules, users, agent list.

Write both **outside the checkout**. A dump holds every warning, rule, user
and agent — with the users' password hashes and second-factor secrets, and
employees' names, files and destinations. The checkout is a git repository
on a shared server and the Docker build context: a stray `git add -A` would
publish the dump, a build would carry it along. `BACKUP` below is any
directory that is not the repository — `.gitignore` and `.dockerignore` also
cover `*.sql.gz`, but do not rely on them.

```bash
BACKUP=/var/backups/deelpe   # not the checkout
umask 077                    # readable by nobody else
mkdir -p "$BACKUP"

# Docker
docker compose exec -T db pg_dump -U deelpe deelpe | gzip > "$BACKUP/deelpe-$(date +%F).sql.gz"
docker compose cp server:/var/lib/deelpe-server "$BACKUP/deelpe-ca-backup"

# .deb
sudo -u postgres pg_dump deelpe | gzip > "$BACKUP/deelpe-$(date +%F).sql.gz"
sudo tar czf "$BACKUP/deelpe-ca-backup.tgz" -C /var/lib deelpe-server
```

### Updating

Migrations run at startup on their own; there is no path back to an older
version. Back up first.

```bash
# Docker, building from the release branch with DEELPE_SERVER_IMAGE unset
cd /opt/dlp && git pull --ff-only && docker compose up -d --build --no-deps server

# .deb
sudo apt install ./deelpe-server_<new>.deb && sudo systemctl restart deelpe-server
```

**Prebuilt Docker image.** Use the Compose file that supports
`DEELPE_SERVER_IMAGE`. Set it in `.env` to
`ghcr.io/dlprevent-dev/dlprevent:latest` or pin a published tag such as
`ghcr.io/dlprevent-dev/dlprevent:v0.5.4`. Change a pinned tag for each
upgrade. Private packages require a registry login with read access.

```bash
# First install with the prebuilt image
docker compose pull && docker compose up -d --no-build

# Later upgrades, after backing up, with the database already running
docker compose pull server && docker compose up -d --no-build --no-deps server
docker compose logs --tail=50 server
```

With release checks enabled, administrators see newer server versions under
*Overview → Central server*. The notice compares the configured repository's
latest stable tag to the running version. Check that the image build has
finished and the tag is available before upgrading. The host runs the update
commands. The dashboard has no access to the Docker socket.

Older agents keep reporting while you upgrade the server.
*Overview → Central server* shows the running version. If it still shows
the old one — or `git pull` stops with *divergent branches* on a checkout from
before 2026-09-30 — see
[TROUBLESHOOTING.md → Central server](TROUBLESHOOTING.md#central-server).

### Admin password lost

There is no reset command. If no second admin is left: delete all users and
restart the service — with no users at startup it creates `admin` with a new
random password and writes it to the log. Sessions, attributions in warnings
and tokens hang off that (cascade); the warnings themselves stay.

```bash
docker compose exec -T db psql -U deelpe -d deelpe -c "DELETE FROM users;"
docker compose restart server && docker compose logs server | grep -i password
```

### Uninstalling the central server

**Disconnect the agents first** (chapters 2 to 4), otherwise they run into
the void: the Mac service keeps the last distributed folders and strict
folders in its local configuration and goes on blocking, with nobody left who
could switch the rule off.

```bash
# Docker: containers gone, data stays
docker compose down
# Docker: everything gone, including CA and database — irreversible
docker compose down -v

# .deb
sudo systemctl disable --now deelpe-server
sudo apt purge deelpe-server
sudo rm -rf /var/lib/deelpe-server /etc/deelpe-server
sudo -u postgres psql -c "DROP DATABASE deelpe" -c "DROP USER deelpe"
sudo deluser --system deelpe-server
```

`docker compose down -v` takes the containers, the network and the named
volumes — the database and `DEELPE_DATA_DIR` with the CA are gone at that
point and no backup restores what was not backed up. What it does **not**
take: the two images (about 850 MB) and the clone in `/opt/dlp`, whose `.env`
still holds `POSTGRES_PASSWORD` and `DEELPE_SERVER_NAMES`.

```bash
docker image rm deelpe-server:latest postgres:18
rm -rf /opt/dlp                                # clone with .env — nothing of yours in it?
```

Nothing left over — all four must come back empty:

```bash
docker ps -a --filter name=dlp-               # no container
docker volume ls | grep dlp_                  # dlp_db and dlp_server gone
sudo -u postgres psql -lqt | grep deelpe      # no database (option B)
ss -lntup | grep -E ':(8443|8444|514)'        # nothing listening any more
```

A `.deb` install leaves nothing beyond those paths: no logrotate snippet, no
cron entry, and the journal keeps the old log lines until it rotates them out
by itself (`journalctl --vacuum-time=1d -u deelpe-server` if they should go
now).

---

## 2. Agent on the Mac

### Installing

Requirements for building: Xcode Command Line Tools, Rust (see
`rust-toolchain.toml`). The app runs on macOS 14 or newer.

```bash
apps/macos/DeelpeBar/build.sh
```

Result: `apps/macos/DeelpeBar/build/DLPrevent.app` — the app contains the
service and the plists and can install itself — and next to it
`build/DLPrevent.zip`, the same bundle packed for the dashboard (see
"Into the dashboard" below). Copy it to the target device
(remote support, MDM, USB), then:

```bash
cp -R DLPrevent.app /Applications/ && open /Applications/DLPrevent.app
```

Build and install on the same Mac in one go:

```bash
apps/macos/DeelpeBar/build.sh && rm -rf /Applications/DLPrevent.app && cp -R apps/macos/DeelpeBar/build/DLPrevent.app /Applications/ && open /Applications/DLPrevent.app
```

### Network blocking (content filter)

A strict folder with **enforce** cages the program that read from it: for
60 s after its last read it reaches only the rule's allowed destinations and
private addresses (RFC 1918/4193, loopback, link-local). On the Mac that is a
Network Extension content filter inside the app. macOS loads it only from a
build signed with a **Developer ID**, carrying provisioning profiles with the
Network Extension capability, and notarized. A plain `build.sh` leaves it
out; the app then reports as before and its settings say the filter is
missing.

Once, in the Apple Developer portal (Certificates, Identifiers & Profiles):

1. **Certificate:** a *Developer ID Application* certificate, in the login
   keychain of the building Mac.
2. **Two App IDs** (explicit):
   - `ch.deelpe.bar` — the app, capabilities *Network Extensions* and
     *System Extension*
   - `ch.deelpe.bar.filter` — the filter, capability *Network Extensions*

   No app group to register: the filter's Mach service needs one, and
   `build.sh` writes the team-prefixed macOS form `<TEAMID>.ch.deelpe.filter`
   into its entitlements, which needs no portal entry.
3. **Two provisioning profiles,** type *Developer ID*, one per App ID.
   Download both.
4. **Notarization:** an app-specific password, stored once with
   `xcrun notarytool store-credentials deelpe-notary --apple-id … --team-id <TEAMID>`.

Then:

```bash
DEVELOPER_ID="Developer ID Application: Your Name (TEAMID)" TEAM_ID=TEAMID \
APP_PROFILE=~/Downloads/DLPrevent.provisionprofile \
FILTER_PROFILE=~/Downloads/DLPrevent_Filter.provisionprofile \
NOTARY_PROFILE=deelpe-notary apps/macos/DeelpeBar/build.sh
```

On the Mac, after installing the app to `/Applications`: settings → General →
**Network blocking → Enable…**. macOS asks twice — once to allow the system
extension (System Settings › General › Login Items & Extensions › Network
Extensions), once to allow the filter configuration. The row then says *On*.

What it does and does not do:

- A caged process's **new** connections outside its permits are refused.
  A connection it had open before the cage is cut once another 256 KiB go
  out over it; that much can still leave.
- The cage holds the **process** that read, and whatever it starts
  afterwards; a program started by the same parent *before* the read stays
  free. Safari and Mail helpers count for their app.
- Name entries in the allowlist (`chatgpt.com`) do not apply here — the
  filter sees addresses. Enter the network behind a destination.
- It fails **open**: service stopped, filter disabled, relay missing → no
  cage, and the dashboard shows the sensor *network cage* in red.

### Into the dashboard

So that the enrollment command fetches the app from the central server
instead of somebody carrying it over by hand, upload `build/DLPrevent.zip`
as an administrator: **Agents → Updates → the macOS row → Replace**. As long as
nothing is stored for macOS the row is hidden; then the dialog under
**Agents → Enroll agent → macOS** offers "Upload it now". The server checks
the `PK` header and keeps the file as `DLPrevent.zip`; the local file name
does not matter. With a signing key set or compiled in — the Docker image
carries the DLPrevent key — it also wants the matching `.sig`, picked in the
same file dialog; see [Where the program comes from](#where-the-program-comes-from).

What the zip has to look like is decided by the enrollment command: it
unpacks it with `unzip -d /Applications`, so `DLPrevent.app` has to be the
top level of the archive. `build.sh` packs it with `zip -y` for that reason
and not with `ditto -c -k`: ditto writes AppleDouble entries which unzip
drops inside the bundle, and the signature of the unpacked app is then
broken ("a sealed resource is missing or invalid").

Two limits: `build.sh` builds for the architecture of the build machine, so
a zip from an Apple-Silicon Mac does not run on an Intel one. And macOS
agents do not update themselves — the upload serves the enrollment
download, nothing goes out to devices already enrolled.

In the app (lock icon in the menu bar):

1. **Install service…** — asks once for the admin password, creates
   `/usr/local/bin/deelpe` and the LaunchDaemon, and starts it. Enrolment
   comes after this step, never before: until here the program sits inside
   the app bundle, and `sudo deelpe central enroll` answers `command not
   found`.
2. Red bar "The service lacks “Full Disk Access”": **Open System Settings**, add
   `/usr/local/bin/deelpe` there with `+` and ⌘⇧G, then **Restart service…**
   back in the app. Without it the service sees no file access
   (`ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`).
3. If antivirus is running, add an exception for `/usr/local/bin/deelpe`
   (needed with Bitdefender).
4. Protect a folder with `+`. Asks for the admin password: the service accepts
   changes to the protection and exception lists only from root, so no
   program running as the user can quietly switch protection off.
5. If a service reports constantly, click **Ignore this process** in the
   warning. The list is in the gear menu.
6. On first start macOS asks whether DLPrevent may show notifications. New
   warnings arrive as notifications; a click opens the window.
7. In the gear menu: "Start at login" and "Reinstall service…" (after an app
   update). The IP reputation check is not configured here — it runs on the
   central server, under Settings → Reputation in the dashboard.
8. The table loads the most recent 500 warnings. The filter field above it:
   every word must occur (process, file, IP, path, ID), `-word` excludes,
   e.g. `-claude`. The "All stored" checkbox loads everything.
9. Export: "Export" above the warning list, CSV or JSON. Always contains all
   stored warnings.

Test: upload a file from the folder somewhere with `curl -F`. The icon turns
red and the warning appears in the table. "How" shows the route the data took
to the sender.

Warnings are kept in `/var/lib/deelpe/alerts.jsonl` (one JSON line per
warning, readable by root only). Retention is `alert_retain_days` in
`/etc/deelpe/config.json`, default 365, `0` = unlimited. Alongside it:
`state.json` (the correlator's memory, survives a service restart),
`learned.json` (learning phase and pairs) and `changes.log` (every change to
the protection, exception and pair lists). If a sensor dies, the service
restarts it with a growing pause; meanwhile the error is shown in the app.
The service remembers checksums of `config.json` and `learned.json`; if a
file is edited behind its back, the app shows a red bar and `changes.log`
gets a line.

### Connecting to the central server

In the dashboard: **Agents → Enroll agent**, give it a label, **Device:
macOS**, create the token. The command shown contains address, token and CA
fingerprint. If an app bundle has been uploaded, there are two commands: the
first downloads and opens the app, the second enrolls.

> The address in the command is the name **you used to reach the dashboard**.
> Open the dashboard under the name the agents will use — otherwise correct
> the address in the command by hand; the fingerprint stays the same.

In DLPrevent under gear → **Central server** paste the enrollment command and click
**Connect…**, or on the command line:

```bash
sudo deelpe central enroll https://dlp.company.local:8444 <token> --ca-sha256 <fingerprint>
deelpe central status
```

A token enrolls any number of devices until it expires (**Valid for**, 24 hours
unless you change it) or you revoke it in the token list —
unless you set **Devices**, then it stops at that count. From then on the service reports
every 30 seconds and picks up the absolute rule paths from the central
server.

### CLI only (without the app)

```bash
cargo build --release
sudo ./target/release/deelpe daemon        # needs FDA for the terminal program
sudo ./target/release/deelpe watch add ~/Taxes     # changes only as root
./target/release/deelpe status             # also shows sensor health
./target/release/deelpe alerts             # latest 500, --all for everything
./target/release/deelpe show 3
./target/release/deelpe export -o alerts.csv            # or --format json
./target/release/deelpe ignore list                     # add / remove TEAM/signing-id (with sudo)
./target/release/deelpe learn status                    # phase and learned pairs
sudo ./target/release/deelpe learn confirm              # forget <key> / remember <id> / flag <id> / restart
./target/release/deelpe central status                  # link to the central server
sudo ./target/release/deelpe central enroll https://server:8444 <token> --ca-sha256 <fp>
sudo ./target/release/deelpe central remove
```

Started from a terminal, Full Disk Access goes to the terminal program
(iTerm, Terminal.app), not to the binary — see
[TROUBLESHOOTING.md](TROUBLESHOOTING.md).

### Updating

Build the new app, replace `/Applications/DLPrevent.app`, then in the app
gear → **Reinstall service…**. Enrollment, warnings and learning phase stay —
they live in `/etc/deelpe` and `/var/lib/deelpe`, not in the app.

### Uninstalling

Order matters: disconnect first, wait a minute, then remove. The service
releases the central server's folders and their strict locks by itself on the
next round — as long as it is still running. Switch it off beforehand and you
have to take the remains out of `/etc/deelpe/config.json` by hand.

```bash
sudo deelpe central remove          # credentials gone, the service releases the rest
sleep 70
sudo deelpe watch list              # only locally protected folders left
sudo deelpe watch remove /path      # per folder, if anything remains
```

Remove service and app (the app has no button for this):

```bash
sudo launchctl bootout system /Library/LaunchDaemons/ch.deelpe.daemon.plist
sudo rm -f /Library/LaunchDaemons/ch.deelpe.daemon.plist /usr/local/bin/deelpe /var/run/deelpe.sock
rm -f ~/Library/LaunchAgents/ch.deelpe.bar.plist          # start at login
rm -rf /Applications/DLPrevent.app
```

Leftover data — the warnings are the record, so delete them deliberately:

```bash
sudo rm -rf /etc/deelpe /var/lib/deelpe /var/log/deelpe.log
```

Finally, remove the `deelpe` entry under System Settings → Privacy → Full
Disk Access, and in the dashboard **Revoke** the agent, then **Delete**.

---

## 3. Agent on Windows

Applies to both roles: **workstation** (`--endpoint`, sees what processes
read from protected folders and where they send it) and **file server**
(without `--endpoint`, reads the security event log). The role is fixed at
enrollment and can only be changed by enrolling again. **Both roles use the
same EXE.**

What the role decides:

| | File server | Workstation (`--endpoint`) |
|---|---|---|
| Sees | the security event log (4663/5145), SACLs on the rule folders | its own file and network events (ETW) |
| Reports | accesses per user against the hard limit, and files that land in a rule folder | correlated flows out of a protected folder, files that land in one, learning phase |
| Acts | no intervention against a flow — it observes and reports (it does set the audit policy and the SACLs it needs) | strict folder: removes the copy, cages the sender, asks before a browser upload |
| Gets rules | as they stand — it resolves a share name itself | translated: `GL` becomes `\\srv01\GL`; a rule it cannot resolve is skipped and reported |

**Check the role after enrolling.** A wrong role is silent: the agent reports,
the dashboard turns green, and the wrong loop runs. The first log lines after
`service start` say which one it is — `endpoint agent running` for a
workstation, `rules received, starting to read` for a file server:

```powershell
.\deelpe-winagent.exe status
Get-Content C:\ProgramData\deelpe\agent.log -Tail 5
```

### Installing

The quickest way is the command from the dashboard: Agents → **Enroll agent**
→ Device → create the token. If an installer has been uploaded, the command
shown downloads the EXE onto the machine, checks its SHA-256, enrolls,
installs the service and starts it — one paste, as administrator. The manual
route below is what it does step by step.

To build the EXE yourself:

```bash
cargo win-build
# → target/x86_64-pc-windows-gnu/release/deelpe-winagent.exe
```

Fourteen of the agent's sixteen modules carry `cfg(windows)` code, so a plain
`cargo check` on a Mac or Linux box never type-checks the bulk of it. After
touching `crates/deelpe-winagent` or `crates/deelpe-sensors/src/windows`,
run the target build:

```bash
cargo win
```

Both are aliases in `.cargo/config.toml`. They need the toolchain once:
`rustup target add x86_64-pc-windows-gnu` and a mingw-w64 linker
(`brew install mingw-w64`, or `apt install gcc-mingw-w64-x86-64`).

On the target machine **as administrator**, PowerShell (separate with `;`,
not `&&`):

```powershell
New-Item -ItemType Directory -Force "C:\Program Files\deelpe"
Copy-Item deelpe-winagent.exe "C:\Program Files\deelpe\"
cd "C:\Program Files\deelpe"
```

The EXE has to be in its final place before the service is set up: the
service points at exactly that path. From a temp folder, `service install`
refuses to work.

**Check once per Windows version** that event tracing delivers (workstation
role only) — while it runs, open a file on the share and upload something:

```powershell
.\deelpe-winagent.exe trace --seconds 30
```

Both `file` **and** `net` lines must appear. If one kind is missing, the
output names the place in the code that holds the keywords.

Enroll and install as a service (the command is shown in the dashboard under
Agents → Enroll agent → **Device: Windows** → **Role: Workstation** or **File
server**):

```powershell
.\deelpe-winagent.exe enroll https://dlp.company.local:8444 <token> --ca-sha256 <fingerprint> --endpoint
.\deelpe-winagent.exe service install
.\deelpe-winagent.exe service start
.\deelpe-winagent.exe status
```

Without `--account` the service runs as LocalSystem — more privilege than
needed. Better a dedicated account, and on a domain file server a gMSA:

```powershell
.\deelpe-winagent.exe service install --account "DOMAIN\deelpe-svc$"
.\deelpe-winagent.exe rights grant --account "DOMAIN\deelpe-svc$"
```

The two commands do different jobs, and the order above matters:

- `service install --account` registers the service **and** fixes the file
  permissions: read and execute on the EXE, modify on
  `C:\ProgramData\deelpe`. `service start` does it again, because every
  update sets the same trap (see *Updating* below).
- `rights grant --account` grants exactly what the agent needs and nothing
  more: `SeServiceLogonRight`, `SeSecurityPrivilege`, and membership in
  **Event Log Readers**. Deliberately not: Administrators.

One thing neither of them does: membership in **Performance Log Users**,
which the account needs for event tracing (workstation role). Add that by
hand or by group policy.

Two commands help when a rule stays silent on site: `check` verifies the
audit policy and the SACL of every rule folder (file server role), `probe
--back 500 --limit 15` dumps the last records the agent actually sees in the
security event log with their fields, so you can tell whether events arrive
at all. `shares` lists the server's shares as the dashboard would show them.

**Rule paths must be complete.** A workstation cannot resolve `GL`; there the
rule needs `\\srv01\GL`, not a mapped letter such as `G:\GL`. For the shares
of an enrolled Windows file server the central server fills the path in. A name
that matches none of them protects nothing on the workstation; the dashboard
marks such a rule *Not on workstations* (see [SERVER.md](SERVER.md#windows-workstation-endpoint-agent)).

**The browser upload is blocked in Firefox straight away, in Chrome and Edge
only once the browser is cloud-managed** (workstation role).
`service install` also writes the content-analysis policy under
`HKLM\SOFTWARE\Policies\Mozilla\Firefox\ContentAnalysis`, which is what makes
Firefox ask the agent before an upload and wait for the verdict — the only
mechanism that acts before the bytes move. **Firefox reads the policy at
start-up, so restart it once after the install.** `service install` writes the
connector policy for Chrome and Edge too, but they ignore it until the browser
carries an enrollment token: enter it under **Settings → Interfaces** (*Chrome
enrollment token*, *Edge enrollment token*) and the agent writes it to the
registry with its next configuration. A service account without write access
to those registry keys cannot do that and says so in `agent.log`. Without the
token an upload out of a strict folder in Chrome or Edge is reported
afterwards, not blocked — see the connector section in
[SERVER.md](SERVER.md).

### Windows copy actions

Upgrade the central server and web UI first (migration 0028), then the
Windows **workstation** agent. File servers continue to monitor access.
In **Rules**, edit a strict folder, enable **Enforce** and choose **Windows
workstation copies after the write**. The Linux setting is independent.

| Choice | Windows workstation behaviour |
| --- | --- |
| Report only | Raise the alert and leave the file and its permissions alone. |
| Quarantine | Try to retain the denied copy in a private vault. If the checks fail the original stays in place. |
| Delete permanently | Use the existing lock and delete action. There is no recovery command. |

New dashboard rules start on Report only. Existing enforced rules retain
Delete. A legacy API request that **creates** an enforced rule without
`windows_copy` retains the old deletion behaviour. When editing, an omitted
field preserves the current choice. API values are `report`, `quarantine`
and `delete`.

**Mixed versions.** Once they receive a Report or Quarantine rule, older
workstations report it without enforcing the copy, network or browser
restrictions for that rule. Updated workstations keep the network cage
and browser controls independent of the copy action. An offline machine
continues to use its last received policy, which may still specify Delete.
Check agent versions and allow a check-in before testing.

The agent tries to reopen the file referenced during event processing for
up to ten seconds, with up to eight captures at a time. It requires a
same-name copy to local NTFS, access to read and remove it, and verifiable
local rule roots. UNC destinations, directory junctions, hard links,
alternate data streams, encrypted files and files still in use can lead to
an alert without removal. Quarantine never falls back to permanent deletion.
Event tracing delivers names after the write. Replacement before the
sensor opens the file remains a limitation. Test backup tools and large
copies before rollout. Linux executable exemptions apply only to Linux.

The private vault at `C:\ProgramData\deelpe\quarantine` allows SYSTEM,
administrators and the service account. Keep it outside protected trees
and provide space for the copies. The agent records the owner SID, access
list, original path, directory identity, size, timestamps and local alert
ID. File contents and the access list stay on the workstation. Resetting
a non-persistent desktop can discard the vault.

To release a file, open **Monitoring → Quarantine** as an administrator.
Check the Windows agent, path, owner SID and alert. Choose **Restore**
and confirm. The original directory must still exist on the same volume.
Restore refuses to overwrite and reapplies the stored DACL and modification
time. The restored file is owned by the creating service or its default
owner. The original SID is shown for reference. Verify the restored file
before choosing **Permanently delete** to remove just the vault copy.
Offline orders wait for check-in. **System → Audit log** records the request
and result. Use the dashboard for Windows restore. The local `deelpe restore`
command is for Linux.

**Validation status.** The Windows x64 binary and NTFS test were cross-built.
Server tests and dashboard checks used a test database. Native Windows
capture and restore still need verification. On a Windows test workstation
with the GNU Rust target, run the following in the repository.

```powershell
cargo test --locked -p deelpe-winagent --target x86_64-pc-windows-gnu ntfs_capture_restore_replay_and_permanent_removal
```

Then use a disposable strict folder and a same-name copy in a second
folder. Check the denied alert, test offline restore and verify the file
hash. Repeat restore with the destination occupied and confirm it fails.
Delete the retained entry and verify the restored file still exists.

### Updating

With [tamper protection](SERVER.md#tamper-protection) on, release the device
in the dashboard first; an update from the dashboard needs no release.

Run this from any directory, not from `C:\Program Files\deelpe` — a shell
standing in that folder holds it open. `Stop-Service` is used instead of
`service stop` on purpose: it returns only once the service really is
stopped, while `service stop` returns as soon as the stop was requested and
the next `Copy-Item` then hits "the process cannot access the file".

```powershell
$exe = "C:\Program Files\deelpe\deelpe-winagent.exe"
Stop-Service deelpe-winagent
Copy-Item -Force <new>\deelpe-winagent.exe $exe
icacls $exe /reset
& $exe service start
& $exe status
```

**`icacls $exe /reset` is not optional on a machine whose service runs under
a dedicated account** (file server, domain controller — see chapter 5). A file
copied out of `C:\temp` brings that folder's access list with it, the service
account is not on it, and the service then does not start — with no error, no
entry in `agent.log`, nothing but a service that stays stopped. `/reset` puts
the inherited rights of `C:\Program Files\deelpe` back. Under LocalSystem it
costs nothing, so it stays in the block either way.

Enrollment and state live in `C:\ProgramData\deelpe` and stay. Only if the
service path changes: `service uninstall`, then `service install`.

### Uninstalling

Under [tamper protection](SERVER.md#tamper-protection) the device has to be
released first; without a connection, `service uninstall --code <CODE>` with
the one-time code from the dashboard replaces the first two lines.

Again from any directory except the install folder itself:

```powershell
$exe = "C:\Program Files\deelpe\deelpe-winagent.exe"
Stop-Service deelpe-winagent
& $exe service uninstall
Remove-Item -Recurse -Force C:\ProgramData\deelpe      # credentials, state, log, quarantined copies
Remove-Item -Recurse -Force "C:\Program Files\deelpe"
```

Restore what is still needed from **Monitoring → Quarantine** first: the vault
goes with that folder.

`Remove-Item` on the program folder fails with "access denied" as long as the
service still exists — then `service uninstall` did not run. Check with
`Get-Service deelpe-winagent`.

If the program was deleted before `service uninstall` ran, the binary that
cleans up is gone and three remnants stay behind. Remove them by hand:

```powershell
sc.exe delete deelpe-winagent
Remove-Item -Recurse -Force 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\ContentAnalysis'
foreach ($k in 'Google\Chrome', 'Microsoft\Edge') {
  foreach ($v in 'OnFileAttachedEnterpriseConnector', 'OnBulkDataEntryEnterpriseConnector', 'OnPrintEnterpriseConnector',
                 'CloudManagementEnrollmentToken', 'EdgeManagementEnrollmentToken') {
    Remove-ItemProperty "HKLM:\SOFTWARE\Policies\$k" -Name $v -ErrorAction SilentlyContinue
  }
}
```

The second one is the Firefox content-analysis policy. Left in place, Firefox
keeps asking an agent that no longer answers and waits for the timeout on
every upload — restart it once after removing the key. The third is the same
policy for Chrome and Edge, with their enrollment tokens; those keys are
shared with the browser's other policies, so only the values go.

Nothing left over — all four must answer this way:

```powershell
Get-Service deelpe-winagent                    # → "Cannot find any service"
Test-Path "C:\Program Files\deelpe", C:\ProgramData\deelpe   # → False, False
Test-Path 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\ContentAnalysis'  # → False
& "C:\Program Files\deelpe\deelpe-winagent.exe" --version    # → not recognized
```

**The service is still in `services.msc`.** Two different cases, and
`sc.exe query deelpe-winagent` tells them apart:

| Answer | Meaning | What helps |
|---|---|---|
| 1060, "does not exist" | gone, the console is showing a stale view | close every `services.msc` window and open it again — F5 does not do it |
| `STOPPED`, or 1072 "marked for deletion" | the deletion is waiting on an open handle | close the consoles, then `sc.exe delete deelpe-winagent` again |

The open handle is usually `services.msc` itself. On a machine with a
dedicated service account also look for a process of that account that is
still running (`Get-Process -IncludeUserName deelpe-winagent`). If 1072
survives all of that, only a restart clears it — deleting
`HKLM\SYSTEM\CurrentControlSet\Services\deelpe-winagent` by hand takes the
registration away while the SCM keeps the service in memory, which is worse
than waiting.

The blocking ends with the service, and removing `C:\ProgramData\deelpe`
takes the stored rule set with it — the workstation agent keeps its last
accepted rules there so that it protects from the first second after a
restart, even without the central server (see docs/SERVER.md). Leave that
folder in place and the rules come back with the service. Afterwards
**Revoke** in the dashboard, then **Delete**.

With a dedicated service account, take the privileges back as well:

```powershell
& "C:\Program Files\deelpe\deelpe-winagent.exe" rights revoke --account "DOMAIN\deelpe-svc$"
```

Before deleting the program, obviously — afterwards only `ntrights` or the
group policy editor can take them back.

What does **not** disappear by itself (file server role only): the audit
policy and the audit entries (SACL) the agent set on the rule folders. To
undo them, if nothing else needs them:

```powershell
# GUIDs rather than names: the names are localised, the GUIDs are not.
auditpol /set /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /success:disable
auditpol /set /subcategory:"{0CCE9244-69AE-11D9-BED3-505054503030}" /success:disable
```

Those are "File System" and "Detailed File Share". Only switch them off if no
other auditing builds on them.

Remove the SACL itself through folder properties → Security → Advanced →
Auditing (entry "Everyone", Read).

## Processes without alerts

Dashboard → **Settings → Detection → Allowed processes**: one program name
per line, `#` starts a comment.

```
# backup and sync clients: they read the share by design
onedrive.exe
backup-agent.exe
```

The list goes to every agent with its next report — nothing to edit on the
machine, no restart. Matching is by program name, case-insensitive.

Those processes produce no learning-phase, `new` or `deviation` alert. A
**strict folder still applies**: a forbidden destination stays a `denied`
alert and the intervention still happens. The list only removes the noise of
a process you already know — which is also why a piece of malware calling
itself `teams.exe` gets past the list but not past a strict folder.

---

## 4. Agent on Linux

The same program as on the Mac — `deelpe`, one binary, service plus CLI.
Underneath it is **fanotify** for file access and **`ss`** for the bytes
sent. No kernel module, but root: fanotify needs `CAP_SYS_ADMIN`.

**Does the host run an AI agent (Hermes)?** Then two more things are worth
switching on, and the agent already carries both: every tool call of the AI
agent in the log, and the findings of **dlprevent-guard**, a separate
container between the AI agent and its model that catches prompt injections
and data on its way out. The agent's sensors *hermes* and *llm guard* start
with it and idle until there is something to read — green in `deelpe status`
either way. What to install beside it, and how to harden the AI agent
itself: [HERMES.md](HERMES.md).

### Linux VM checks

On 2026-12-15 we ran the same ARM64 agent (0.2.0, source 3328b90) in
three Lima VMs. The Debian 12 build needed glibc 2.34 and started on all
three. We first installed the deb on Ubuntu and its binary and unit on
Rocky. We repeated the checks with the completed deb and RPM. Both shipped
the same agent (SHA-256
`995b70694c8a494cac1ff0b7a8763271973645d3e873d413fc97fad81d42a8e4`).

| Guest | Kernel | glibc | systemd start | cp alert | TCP cage | Open guard |
|---|---|---|---|---|---|---|
| Ubuntu 22.04.5 | 5.15.0-203-generic | 2.35 | pass | pass | pass | pass |
| Ubuntu 24.04.5 | 6.8.0-147-generic | 2.39 | pass | pass | pass | pass |
| Rocky Linux 9.9, SELinux enforcing | 5.14.0-741.22.1.el9_9 | 2.34 | pass | pass | pass | pass |

Run `sudo bash scripts/test-agent-vm.sh` on a fresh, disposable VM with
the package installed and Python 3 available. It checks that a same-name
copy generates a denied alert and survives under a legacy rule, a local TCP
listener becomes unreachable to the reader, and a guarded open fails.
It first runs `scripts/test-guard-sftp.sh`, which checks the SFTP and SSH exceptions
against the VM's own sshd with two clients in network namespaces and creates
two temporary accounts for it. On 2026-12-23 that passed on Ubuntu 24.04 and
on Rocky Linux 9.9 with SELinux enforcing, both ARM64.
The scripts restart the service and write temporary test policy. These
results cover ARM64 and Rocky as the EL9 comparison. Repeat on x86-64 and
on Red Hat Enterprise Linux itself before claiming those platforms.

### Building the package

```bash
scripts/build-agent-deb.sh          # → dist/deelpe_<version>-1_amd64.deb + SHA-256
scripts/build-agent-deb.sh arm64    # Raspberry Pi, Graviton, Ampere
```

Runs in Docker and works from a Mac as well. **Not** `cargo deb -p deelpe`
straight away: a `.deb` carries a Linux binary, and its architecture comes
from where it was built. On a Mac that packages a macOS binary; in Docker on
Apple Silicon without `--platform` it packages arm64, which no amd64 server
installs — and `dpkg` only says so at the far end, after the rollout. The
script spells the architecture out every time.

### Installing

```bash
# The architecture is in the glob on purpose: with both builds in one
# directory, a plain deelpe_*.deb takes whichever comes first.
sudo apt install ./deelpe_*_amd64.deb            # Debian/Ubuntu, pulls iproute2
systemctl is-active deelpe                       # → active
deelpe status                                    # → fanotify and procnet green
```

**The package enables and starts the service itself.** If `is-active` says
anything else, start it by hand and look at why it did not come up:

```bash
sudo systemctl enable --now deelpe
journalctl -u deelpe -n 50 --no-pager
```

The usual reason is a container or an image build, where
`/usr/sbin/policy-rc.d` suppresses service starts. On an ordinary host that
file does not exist.

### RPM for Enterprise Linux 9

From 0.3.6 on, every release has the RPM for x86-64 and ARM64. It carries no
GPG signature; compare it with `SHA256SUMS`, and sign it with your
distribution key if you serve it from your own repository.

To build it yourself, build the deb as above. On an EL9 builder of the same architecture with
`rpm-build binutils cpio` installed, put the extracted
`dist/deelpe-linux-arm64` or `dist/deelpe-linux-amd64` in the same checkout.
Run `scripts/build-agent-rpm.sh` (optional argument is the release number,
default 1). It checks the packaged binary byte for byte for dashboard updates.

```bash
sudo dnf install ./dist/deelpe-0.2.0-1.el9.aarch64.rpm
systemctl is-active deelpe
sudo dnf upgrade ./dist/deelpe-0.2.0-2.el9.aarch64.rpm
sudo dnf remove deelpe
```

The RPM requires iproute, nftables and sqlite-libs. Installation enables and
starts the service. Upgrade restarts a running service. Removal disables and
stops it and retains configuration and state. On Rocky 9.9 ARM64 with
SELinux enforcing, `scripts/test-agent-rpm.sh` passed the VM checks and the
install, release 1 to 2 upgrade and removal sequence with 0.2.0.

### Manual installation

To install the binary directly on a compatible distribution:

```bash
sudo install -m 755 deelpe /usr/local/bin/deelpe
sudo install -m 644 packaging/deelpe.service /etc/systemd/system/
sudo sed -i 's#/usr/bin/deelpe#/usr/local/bin/deelpe#' /etc/systemd/system/deelpe.service
sudo systemctl daemon-reload && sudo systemctl enable --now deelpe
```

### Connecting to the central server

**Agents → Enroll agent → Linux.** The dialog hands out the token and this
command; install the `.deb` first, because nothing is downloaded from the
server here:

```bash
sudo deelpe central enroll https://dlp.company.local:8444 <token> --ca-sha256 <fingerprint>
```

The platform button picks which command is offered. The agent says what it
is when it enrolls, with one exception: only a token made with **File
server** enrolls a file server, because a file server's share table turns
into rule paths on every workstation.

Then the protected folders, unless the dashboard distributes them:

```bash
sudo deelpe watch add /srv/GL
sudo deelpe watch add /home/ubuntu     # a whole home directory — see below
sudo deelpe watch list
deelpe alerts
```

**A whole home directory works, and it is noisy.** Every read below it
counts, `.cache`, `.config` and `.mozilla` included — a browser taints itself
at start-up by reading its own profile, and from then on every upload it
makes is a candidate. The dot-folder exemption in the correlator applies to
copy *targets* only, not to reads.

Where you can, name the folder the data is actually in
(`/home/ubuntu/Documents`). If it has to be the whole home directory, leave
the learning phase running for a day before you confirm it, or it learns the
noise as normal.

Only the token and the fingerprint come from the dashboard for the first
install: the `.deb` goes out through your own channel. Updates afterwards can
come from the dashboard (agents from 0.1.4 on, see "Updating and
uninstalling" below).

### Checking that it works

```bash
echo test > /srv/GL/probe.md          # a write that actually writes
sleep 5 && deelpe alerts              # → one alert, verdict "inbound"
```

**`touch` and `mkdir` produce nothing, and that is not a fault.** fanotify
reports a write when a byte is written; `touch` creates an empty file
without writing one, so no event comes into being at all. Directories are
deliberately not reported either. Browsing a folder carries nothing out.
A file moved across a protected boundary on the same filesystem can
generate a separate rename event. Test ordinary writes with content or `cp`.

Measured on 2026-09-12: `mkdir` and `touch` → nothing, `echo … >` and `cp`
→ an `inbound` alert within three seconds.

For the other direction — the one the agent is really for, reading out of a
protected folder and sending it — the same host can play both ends. Its own
LAN address, not `127.0.0.1`: the sensor skips loopback, because nothing
leaves the machine there.

```bash
head -c 300000 /dev/urandom | base64 > /srv/GL/probe.bin
nc -l -p 9999 >/dev/null &
nc "$(hostname -I | awk '{print $1}')" 9999 < /srv/GL/probe.bin &
sleep 12 && deelpe alerts             # → one alert, the sender is `nc`
```

Three things have to hold, and missing any of them looks exactly like a
broken agent:

- **`deelpe status` shows `procnet` green.** Red means `ss` is missing, and
  then no outbound alert can ever appear. `apt install iproute2`.
- **At least `min_bytes_out` bytes** (4096 by default).
- **The connection is still open at the next poll** (every three seconds).
  Note the missing `-N` above: `nc -N` hangs up the moment the file is
  through, the socket is gone before the sensor looks, and nothing is
  reported. That is the polling ceiling, and the Mac has it too.

One process does both the reading and the sending here. `cat file | nc …`
counts as well, as long as both hang off the same shell: the alert then names
the sender and, under *How*, the reader.

### What Linux sees and what it does not

| | Linux | Windows workstation |
|---|---|---|
| Read from a protected folder | ✅ fanotify | ✅ ETW |
| The copy elsewhere | ✅ | ✅ |
| Bytes sent per process | ✅ TCP, out of `tcp_info` | ✅ TCP and UDP |
| Upload over QUIC/HTTP/3 | ❌ no byte counter in the kernel for UDP | ✅ |
| A connection that opens and closes between two polls | ❌ (as on the Mac) | ✅ |
| Rename / hard link as such | Rename where FAN_RENAME works / no hard-link event | ✅ |
| Mounted CIFS/NFS share | depends on the kernel | ✅ |
| Network cage (strict folder with enforce) | ✅ nftables + cgroup v2 | ✅ WFP |
| Killing the sender | ❌ (nowhere, since 2026-09-09) | ❌ |
| USB / external volume | Removable block devices and USB disks identified in sysfs | ✅ |

**How a Linux process is identified, and what the learning phase does with
it.** macOS has Apple's signature and Windows has a verified code signature;
Linux has neither, so a process is the path of its binary plus that binary's
SHA-256. The learning phase keys its pairs on exactly that
(`hash:/usr/bin/curl:a1b2c3…` → destination), so an `apt upgrade` that
replaces a program makes it a **new** identity: its traffic is reported as
`new` once and has to be learned again. That is the security property doing
its job — a changed binary is a different program — but expect a burst of
`new` alerts after a large update round, and do not confirm them blindly.

Whether a share was covered is not a guess: a log line after every
start names the filesystems that took a mark (`journalctl -u deelpe`). A
protected folder on a filesystem missing from that list is not watched.

### Linux moves and removable storage

The separate **FAN_RENAME** sensor probes the running kernel and filesystems
by requesting real marks. Check `deelpe status`, dashboard sensor health
and the `FAN_RENAME active on` line in `/var/lib/deelpe/agent.log`.
If no marks succeed the sensor reports unavailable and the other sensors
keep running. A green sensor means at least one filesystem accepted a mark.
[Linux added FAN_RENAME in 5.17 and backported it to some older kernels](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html).

A move out of a protected tree on the same filesystem reports both names,
for a file as well as for a whole folder.
Both parents must be resolvable by file handle. Unsupported mounts, stale
parents, non-UTF-8 names, hidden targets and queue overflow can lose events.
Bind aliases can change which path is reported. A directory move does not
generate a list of the files below it. A cross-filesystem move is a copy
and removal, so normal copy detection and policy can apply. Under a Delete
rule such a file goes to quarantine, because the original is gone. A program
other than `mv` that moves a whole folder can remove the originals only after
the copies were deleted, and then the files are lost: use Quarantine where
people move folders to other disks.

**The agent moves it back** when it came out of

- a strict folder with **Enforce** and a copy action of Quarantine or Delete
  (see the next section). A moved file is the only one there is, so it is
  never deleted or quarantined. Exempt executables stay exempt, and a move
  into a directory that belongs to a user is only undone with **Include home
  directories**;
- a [guarded folder](#guarded-folders), if the program that moved it may not
  open files there.

The kernel tells of a move when it is done, so for a moment the file lies
outside and can be read. It stays there, with the reason in the alert, if

- it was moved on or replaced in the meantime, or its old name is taken again;
- the filesystem is not ext4, XFS or tmpfs, or the kernel does not name the
  moved file (`agent.log` says so at the start);
- the target is hidden (a name with a leading dot in its path): out of a strict
  folder that is not reported either, like a copy.

Linux checks mountinfo and sysfs at startup and every 30 seconds. A disk
or partition with removable media or USB ancestry generates a volume
destination (`Target::Volume`) when a reader writes there, even under a
different filename. Device mapper, network shares and mounts outside the
service namespace may hide the device. Events can be missed before a new
mount is marked or misclassified briefly after removal.

In 0.2.0, `scripts/test-linux-moves.sh` verified on the three ARM64 VMs above a
denied move alert and an intact target on each tested kernel, including
the 5.14 and 5.15 builds. On Ubuntu 24.04 we also passed a mounted
`scsi_debug` removable disk to the script and verified the volume field
with a renamed copy. Physical USB hardware remains unverified.

[Feasibility of earlier enforcement](LINUX-PREVENTION.md)

### Linux copy actions

Choose **Rules → Strict folder → Enforce → Linux copies after the write**.
Existing rules keep **Report only**. Windows copy handling is independent.
On an unmanaged agent the corresponding entry in the `strict` array is

```json
{"path":"/srv/finance","enforce":true,
 "linux_copy":{"action":"quarantine","exempt_processes":["/usr/bin/rsync"],
                "user_dirs":false}}
```

Use `report`, `quarantine` or `delete`. Start with reporting. A process
reading a strict file and writing a same-name file can be a backup job.
Exempt each backup executable by its full resolved path, e.g. `/usr/bin/cp`.
That exempts **all** invocations of that executable from copy removal for
that rule. With exemptions configured, an unidentified writer is spared too.
Alerts and network restrictions remain. The general `allow_processes` list
does not exempt strict copies.

Only a denied, modified copy closed by its writer is eligible. The agent
retains the fanotify descriptor, checks the device, inode and link count
and rejects protected paths and aliases. Linux removal still needs a name.
The agent requires a root-controlled directory chain, a single full mount of
the target filesystem (ext, XFS or tmpfs) and a regular file with one link. User-writable
directories (see the next section), bind aliases, unresolved protected roots and uncertain
identities can therefore yield an alert without removal. Keep the quarantine
outside all protected trees. The alert reason gives the outcome.

#### Home directories

**Include home directories** (`"user_dirs": true`) extends the action to
directories that belong to a user. It is off by default, also after an
upgrade, and needs agent 0.3.5 or newer. Older agents ignore it and keep
reporting.

The copy has to belong to the same user as its directory. From the first
directory that root does not control, every one down to the copy has to
belong to that user as well, and no other filesystem may be mounted in
between. The agent opens the chain without following links and then works on
the opened directory, not on the path. If the user swaps the name at the last
moment, the agent can only remove what that user could have removed. Copies
that root wrote into a home, copies directly in `/tmp` and copies in shared
group directories owned by root stay in place with an alert.

- A copy is recognized by its file name. A program that read
  `README.md` in the strict folder and then saves another `README.md` in the
  home triggers the same action. Prefer **Quarantine** to **Delete** here.
- This is not a barrier against a determined user. A renamed copy, a second
  hard link or a program that still holds the file open keeps the data.
- Homes on NFS, SMB or Btrfs are not covered. An own XFS or ext4 volume for
  `/home` is.
- A user could fill `/var` with copies. For homes the agent therefore stops
  quarantining when less than a tenth of the volume would stay free. The copy
  then stays in place with an alert.
- Restoring applies the same checks, independent of the rule: the directory
  has to belong to root or to the owner of the file. A link in its place is
  refused. Under SELinux the file gets the default label of its directory.

`scripts/test-linux-copy.sh` verified this with an ordinary user on ARM64:
Rocky Linux 9.9 and AlmaLinux 10.3 (SELinux enforcing, XFS, on Alma also with
`/home` as its own volume) and Ubuntu 24.04 (ext4). The 0.3.5 packages passed
it on Rocky Linux 9.9 (RPM, ARM64 and x86-64) and Ubuntu 24.04 (deb, x86-64).

Quarantine copies the data into `/var/lib/deelpe/quarantine/<entry>/`
(root, 0700), syncs it and its JSON record before removing the original,
including across filesystems. The record contains the original path, UID,
GID, mode, modification and quarantine times, size and alert ID. Use the
entry in the alert, e.g. `sudo deelpe restore 42-1797354688350647597`.
Restore needs the original directory and filesystem support for
`O_TMPFILE`. It never overwrites, retains the quarantine entry and restores
ordinary permissions, owner and mtime. Special mode bits, ACLs and extended
attributes are not restored. Review retained and incomplete entries as root.
**Delete** has no recovery command. Neither action prevents the initial copy.

On all three ARM64 guests, `scripts/test-linux-copy.sh` verified a real
`cp`, the alert reason, restore, overwrite refusal, deletion, the backup
exception and refusal to remove a copy through a bind mount. As with any
root service, this assumes trusted administrators and a trusted kernel.
The Linux [unlinkat interface](https://man7.org/linux/man-pages/man2/unlink.2.html)
does not provide an atomic compare-inode-and-remove operation against a
concurrent privileged actor.

### Restore a Linux copy from the dashboard

Upgrade the central server (including the web UI) and the enrolled Linux
agent. The server applies migration 0027 on startup. Older agents can keep
reporting alerts. They do not publish quarantine inventory or run commands.
An updated agent can still report to an older server and use local restore.

1. Sign in as an administrator and open **Monitoring → Quarantine**. Find
   the original path or alert number. Check the agent, owner (UID and GID),
   size and time. The alert link opens the central alert when available.
2. Choose **Restore** and confirm. The agent recreates the file at its
   original path using the same checks as `sudo deelpe restore <entry>`.
   A protected destination, an unsafe directory or an existing file will
   block restoration. Check **Failed** for the reason.
3. Wait for **Restored** and verify the file. Restore keeps the vault copy.
   To remove that copy, choose **Permanently delete** and confirm. This
   cannot be undone. The restored file stays in place. A rule set to
   **Delete permanently** bypasses quarantine and has no restore option.

The page shows the last inventory received from each agent. The agent sends
metadata over its client-authenticated connection, including existing valid
entries, up to 100 per check-in. File contents stay on disk. Offline orders
remain queued until check-in. Each agent takes up to eight orders at once.
**System → Audit log** records the administrator's request and the agent's
result separately. A local CLI restore retains the entry and does not
generate a dashboard command result.

The agent saves a receipt before acting. If interrupted, it returns the
saved result on redelivery. If the result is uncertain, inspect the original
path and vault on the agent before requesting another action. Review
incomplete or unsafe entries locally as root.

The dashboard workflow was verified in Chromium with an Ubuntu 24.04 ARM64
VM, including a strict-folder `cp`, offline restore, byte comparison,
overwrite refusal, permanent removal of the retained copy and audit entries.

### Network cage

A strict folder with **enforce** takes the network from the process that read
from it, for 60 s after its last read: it moves into the cgroup
`/sys/fs/cgroup/deelpe-cage/p<pid>`, and the table `inet deelpe_cage` lets it
reach only the rule's allowed addresses and private ranges. Its children go
along, and so does its parent — but only for what the parent starts from then
on. Connections that were already open are rejected at their next packet.

Needs cgroup v2 (every current distribution), `nft` (package `nftables`, a
dependency of the `.deb`) and a kernel with `nft_socket` (Debian, Ubuntu and
RHEL carry it; Docker Desktop's VM kernel does not). If any is missing,
the rule only reports, and the dashboard shows *network cage* red from the
first cage that fails (`deelpe status` does not list it). `nft list table inet deelpe_cage` shows what is caged right now.
The table is removed when the service stops, crashes included
(`ExecStopPost`).

### AI agents (Hermes)

The whole setup — the agent, the LLM guard, guarded folders and hardening
Hermes itself — is in [HERMES.md](HERMES.md). In short:

If an account on the machine runs the Hermes agent, the service reads its
sessions every two seconds — from `~/.hermes/state.db` (current Hermes) or
the older `~/.hermes/sessions/*.jsonl`, under `/root` and `/home/*`: tool
name, shell command, path or search query, never prompts, answers or tool
results. Every call becomes a line in the agent's log on the dashboard. It
is also joined to the program start or file access it caused, and an alert
about that process or its children then names the call:
``agent session 20260924_112608_edaedc (telegram, user Jane Doe (123456789)), tool
terminal `cat … | curl …`, call call_00_…``. The database names the platform
user; the older session files do not, and then the line names the account
whose home the log lies in (`account root`). The join is by command line and
time (up to 2 s before and 30 s after the call); a gateway that runs the same
command for two users in the same seconds gets the first call. The database
is opened for each read and closed again — Hermes refuses to start its
session store while another process holds it.

### LLM guard (prompt injection)

The agent's session logs say what Hermes did; they cannot say whether a web
page it read talked it into doing so. That is the job of `dlprevent-guard`,
a separate container between Hermes and its model provider (its own
repository, AnveGuard's engine plus rules for agent commands). It scans the
user's turn, every tool result and the model's answer, and writes each
finding — rule names and reasons, never the text — to
`/var/log/dlprevent-guard/verdicts.jsonl`.

This service reads that file (sensor *llm guard*) and makes each finding an
alert from `dlprevent-guard`: a finding in flag mode is `new`, a request the
guard refused is `denied`. Repeats of the same rules count up in one row for
10 minutes. Nothing to configure here; without the guard the sensor idles.
The guard's profiles and text rules can come from the dashboard (**Guard**):
[HERMES.md](HERMES.md#profiles-from-the-dashboard).

### Guarded folders

A guarded folder is refused before the first byte: the kernel holds every
open in it until the service answers (fanotify permission events), and `cat`
gets `Operation not permitted`. For what an agent must never read, not for a share
people work in. In **Rules**, choose an absolute path and enable **Linux
open guard**. Enter one command-line fragment per line. **An empty process
list refuses every program except the agent.** This works independently
of Strict and Enforce. Allow a report interval and up to 30 seconds for
new directory marks. Pre-field agents ignore the guard and still watch
the folder. Upgrade agents before relying on the refusal.

The agent caches dashboard entries under `central_guarded` and keeps
local entries under `guarded`. A refusal by any matching guard wins,
including duplicate and nested paths. Disabling or removing a central
rule only removes its own restriction. A temporary outage keeps the last
policy. Removing enrollment releases central entries. Local edits go in
`/etc/deelpe/config.json` and require a service restart (and, under tamper
protection, a [release](SERVER.md#releasing-a-device) first):

```json
"guarded": [{ "path": "/root/.ssh", "processes": ["/usr/local/lib/hermes-agent/"] }]
```

**Allow SFTP from** lets the clients you list through this guard, for a
backup server or an admin's workstation: one IP or network (`10.0.5.0/24`,
`2001:db8::/32`) per line, no names and no ports. Every other program and
every other client stays refused, `scp -O`, `rsync` and `ssh host cat`
included. **Allow all programs over SSH from** lets those through as well:
every program in an SSH session from a listed client, a shell and `sudo` in
it included. Locally (`"ssh"` for all programs):

```json
"guarded": [{ "path": "/srv/payroll", "processes": [],
  "exceptions": [{ "protocol": "sftp", "from": ["10.0.5.0/24"] }] }]
```

- To refuse SFTP only and leave other programs alone, name the fragments
  `sftp-server` and `internal-sftp`.
- To let another client in for a while only, give a
  [temporary permission](SERVER.md#temporary-permissions) (agent 0.5.4).
- An exception lifts the refusal of its own rule. Another guard over the same
  folder still refuses.
- A program belongs to the session as long as it descends from it. One that
  detached (`nohup … &` after the logout, `setsid -f`, `tmux`, `screen`)
  does not, and is refused: whoever attaches to a `tmux` may come from
  anywhere. The same goes for the console, cron and services, and for access
  that does not run through SSH, such as Samba and NFS.
- The exception trusts the account on the client's machine and the account on
  the server alike. Two sessions of the same user are not separated from
  each other: one can start programs through the other (`ptrace`).
- The address is read from the connection of the SSH session, for OpenSSH as
  Debian, Ubuntu and EL9 install it. If it cannot be told, the open is
  refused. An address says where a connection comes from, not who it is:
  behind NAT or a jump host all clients look the same, and root on the
  machine gets around the guard.
- The server's own addresses never count, not even inside a listed network.
  Otherwise anyone with a shell there would come in by SFTP to the server
  itself.
- The guard refuses **opens**, so for all others uploads into the folder fail
  as well as downloads. A file moved out of the folder by a program that may
  not open it there is [moved back](#linux-moves-and-removable-storage). `mv`
  is asked who it is when it starts; another program that ends right after
  the move may be gone by then. A listed client finds the file back in the
  folder in that case, and a guard that names programs leaves it outside.
  Listing, deleting and renaming within the folder are not covered.
- A **hard link** does not get around the guard: a file with a second name
  elsewhere is refused under that name as well, also after the guarded one
  was deleted (until the agent restarts), and the alert says `open refused
  through the hard link …`. The link itself stays. An open in the very
  moment of the link can be faster, and a link to a file that has been in the
  folder for less than 30 s is found with that delay. It works the other way
  round, too: a file from elsewhere that somebody links **into** the folder
  is refused everywhere. Keep `fs.protected_hardlinks` at 1, the default, so
  users can link only files they own or may write to.
- Needs agent 0.3.6 or newer, all programs over SSH 0.5.2. An
  older one refuses the listed clients too, so upgrade agents first.

The alert of an open refused in an SSH session names the client: `open
refused: /srv/payroll is guarded, SFTP from 192.168.1.9`, or `SSH from …` for
other programs.

On Ubuntu 24.04 ARM64 we saved an empty-list guard in the dashboard and
verified that `cat` failed. Disabling it restored access while a local
guard kept refusing opens. The pre-change agent accepted the new rule
and continued reporting. On upgrade the same generation was fetched again.

Which folders are worth it on an agent host: [HERMES.md](HERMES.md#guarded-folders).

`processes` are pieces of a command line; the open is refused when the
process or one of its ancestors carries one, so the agent's shell and its
`cat` are refused and the owner's `ssh` is not. The match is plain text:
`ssh hermes-host` carries `hermes` too and is refused, so pick a piece only
the agent's command line has (its install path). And the ancestors are
walked as the kernel sees them: a program the agent detached (`setsid -f`,
a double fork) hangs off PID 1 and is no longer the agent's. Empty: refused for every
program but the service. Each refusal is a `denied` alert without a
destination. Only the folder and its subfolders are marked, never the
filesystem; a subfolder created later is covered within 30 s. Anything the
service cannot decide is allowed, and if it stops, the kernel allows whatever
was waiting. Program starts are not refused: the kernel asks before the new
program's arguments exist.

### Updating and uninstalling

**From the dashboard (agents from 0.1.4 on).** `scripts/build-agent-deb.sh`
leaves `dist/deelpe-linux-amd64` (or `-arm64`) next to the `.deb`: the bare
program, taken out of the package. Upload it under **Agents → Updates →
Linux amd64**, never the `.deb` — the server refuses anything that is not a
Linux program for that architecture. Then either press **Update now** on one
agent, or set the rollout plan (Agents → Updates → *Edit plan*) for all
of them. The agent downloads over its own connection, checks the SHA-256,
swaps `/usr/bin/deelpe` (the previous one stays as `deelpe.old` until the new
one has reported in) and stops; systemd starts the new one. The sensor
*self-update* says whether it can.

An agent **older than 0.1.4** cannot do this — it does not report its
architecture and has no code for it. That one version goes onto the machine
the manual way below; from then on the dashboard rolls out.

After a dashboard update `dpkg -V deelpe` reports `/usr/bin/deelpe` as
changed, and `dpkg -l` still shows the package's version. Both are expected;
the next `apt install` of a `.deb` puts the package's file back.

An agent up to 0.5.4 with tamper protection on can lock its previous program
while it updates. From then on it logs `previous agent program stays: Operation
not permitted`, and every later update shows as *update not picked up*. Neither
a release nor a new package clears that. Once, as root on the device:

```bash
chattr -i /usr/bin/deelpe.old && rm -f /usr/bin/deelpe.old
```

The agent tries again within six hours, or after a restart of its service.
Agents from 0.5.5 on clear the lock themselves.

**By hand.** With [tamper protection](SERVER.md#tamper-protection) on, `apt`
and `dnf` refuse an upgrade or a removal until the device is released, in the
dashboard or with `sudo deelpe protection unlock --code <CODE>`. If the agent
came from 0.4.0 or older through the dashboard, `apt remove`
[does not refuse yet](SERVER.md#releasing-a-device); installing a newer package
once changes that.

```bash
sudo apt install ./deelpe_<new>.deb && sudo systemctl restart deelpe
```

```bash
sudo systemctl disable --now deelpe && sudo apt purge deelpe
sudo rm -rf /etc/deelpe /var/lib/deelpe /var/run/deelpe.sock
```

Revoke the agent in the dashboard afterwards.

---

## 5. Mass rollout

### Enrollment: one token for the whole rollout

Under **Agents → Enroll agent**, leave **Devices** empty and set **Valid for**
to as many days or weeks as the rollout will take (a year at most). The
dashboard then shows one command that enrolls every machine until you
**revoke** the token in the token list; each one gets its own key and
certificate, only the token is shared. The token list shows how many have used
it (`1000 enrolled`). A number in **Devices** caps it instead.

| Step | Automatable |
|---|---|
| Distribute the EXE / app bundle / `.deb`, install the service | **yes** — GPO, Ansible, Intune, SCCM |
| Enroll (token, certificate) | **yes** — one rollout token, the same command everywhere |

Three things to keep in mind:

- **The token is a secret for as long as it is valid.** Anyone who has it can
  enroll a device of their own until you revoke it or its time runs out. Keep
  it where your deployment tool keeps secrets and **revoke it in the token
  list** once the rollout is done —
  agents already enrolled are not affected. Every enrollment is in the audit
  log with the token's label and the device's IP.
- **Enroll only once per machine.** On Windows every run of the enrollment
  command uses up one enrollment and creates one more agent (`deelpe central
  enroll` on macOS and Linux refuses a second run). A startup script that runs at
  every boot has to check first — on Windows the enrollment lives in
  `C:\ProgramData\deelpe\central.json`:

  ```powershell
  if (-not (Test-Path 'C:\ProgramData\deelpe\central.json')) {
      & 'C:\Program Files\deelpe\deelpe-winagent.exe' enroll https://dlp.company.local:8444 <token> --ca-sha256 <fingerprint> --endpoint
  }
  ```

  Leave out `--endpoint` for a file server.
- **One token per role.** The command decides the role (`--endpoint`), and
  only a token made with **File server** enrolls a file server; a
  workstation token refuses one. Tokens created before this rule enroll no file
  server.

Do **not** try to bake one enrollment into an image: `central.json` holds the
device's private key. Clone it and every clone shares one identity — one
`Revoke` then kills all of them, and the central server cannot tell them
apart. Put the rollout token into the image's first-boot script instead — or,
for machines reset to the image every night, see the next section.

### Terminal servers and Citrix/VDI pools (non-persistent)

A machine that is reset to its golden image every night forgets everything
the agent wrote: its credentials, its learning phase, its alert numbers.
Enrolling with an ordinary token on every boot would make one new agent per
machine per night, start every learning phase over, and restart alert
numbers at 1 — overwriting yesterday's alerts under the same agent.

For these, make the token with **Windows → Workstation → Non-persistent**
ticked and run its command **once on the golden image**. It ends in
`--endpoint --non-persistent`:

```powershell
deelpe-winagent enroll https://dlp.company.local:8444 <token> --ca-sha256 <fingerprint> --endpoint --non-persistent
```

What happens then:

- The image keeps `C:\ProgramData\deelpe\bootstrap.json` (address, token,
  fingerprint; administrators and SYSTEM only). On every boot the service
  enrolls again before it starts watching, retrying until the central server
  answers.
- The central server recognises the **host name** and hands back the agent
  that machine was yesterday — same agent in the list, same rules, under a
  new key. Only a new host name counts against **Devices**.
- What the disk forgets, the central server keeps for the agent: learning
  phase, alert numbers, the recent alerts a learn command refers to, and the
  rules — so the machine protects from the moment it has enrolled, not from
  its first report. The agent sends it along with a report whenever it
  changes.
- Credentials sealed into the image by accident do no harm: a clone notices
  they were made for another host name and enrolls as itself.
- Endpoint alerts name the **user** whose process it was (`CORP\anna`), not
  just the program — on a terminal server the program alone names nobody. The
  dashboard files them under the user's SID, the same key as that person's
  alerts from the file server.

Keep in mind:

- **The token stays in the image and stays a secret.** It has to remain valid
  as long as the image is in use (a year at most — renew the image's token
  before it runs out). Revoking it stops the whole pool from enrolling the
  next morning. Anyone holding it can claim a pool machine's host name and
  shut that machine out until its next boot; every re-enrollment is in the
  audit log (`agent_reenroll`).
- **Only Windows workstations.** The server refuses the flag for every other
  platform: only the Windows agent keeps its state with the central server.
- **One learning phase per machine, not per user.** A pair learned from one
  user's work is known for everyone on that terminal server.
- **A revoked machine stays out.** It comes back every morning and is refused
  every time — not even a token with uses left makes it a new agent. To let
  it in again, delete the revoked agent in the list.
- **The central server has to answer at boot.** Until a machine has enrolled
  it has no credentials and no rules, and it does not watch anything; it
  keeps trying, at most every five minutes.
- **The service runs as LocalSystem.** Naming the user needs to read other
  people's process tokens; under a dedicated account alerts may name no user.

### Windows via group policy

There is no MSI; the agent is a single EXE plus a service. The reliable route
is a **computer startup script** (Computer Configuration → Policies →
Windows Settings → Scripts → Startup), which runs as SYSTEM before anyone
logs in.

Put the EXE on a share every computer account can read (`Domain Computers`,
read only), then this script:

```powershell
# deelpe-install.ps1 — computer startup script, runs as SYSTEM
$src  = '\\srv01\software$\deelpe\deelpe-winagent.exe'
$dir  = 'C:\Program Files\deelpe'
$exe  = Join-Path $dir 'deelpe-winagent.exe'

New-Item -ItemType Directory -Force $dir | Out-Null

# Only copy when it differs, so the script can run at every boot.
$need = -not (Test-Path $exe) -or
        (Get-FileHash $src).Hash -ne (Get-FileHash $exe).Hash
if ($need) {
    if (Get-Service deelpe-winagent -ErrorAction SilentlyContinue) {
        & $exe service stop | Out-Null
        Start-Sleep -Seconds 3
    }
    Copy-Item $src $exe -Force
}

# Install the service once. Enroll with the guarded command from the rollout
# section above, before `service start`.
if (-not (Get-Service deelpe-winagent -ErrorAction SilentlyContinue)) {
    & $exe service install | Out-Null
}
& $exe service start | Out-Null
```

The same script also serves as the **update** mechanism: it compares hashes,
so it is idempotent and can run at every boot. Not under
[tamper protection](SERVER.md#tamper-protection), though: there the program
cannot be replaced from outside, so update from the dashboard instead.

### Updating from the dashboard instead

> **Under a dedicated service account, replacing has to be allowed first.**
> The swap writes the new file next to the running one and renames twice —
> changes to the *folder*, not to the file. Under LocalSystem that works
> anyway; a service account (gMSA, domain account) has nothing there:
>
> ```powershell
> & "C:\Program Files\deelpe\deelpe-winagent.exe" rights allow-self-update --account "CORP\deelpe-svc"
> ```
>
> Without it the agent's **`self-update`** sensor in the dashboard turns red,
> naming the folder and the missing right, and an order stays on "not picked
> up". Anyone still rolling the agent out by GPO or a script does not need
> this and should not grant it: the account may change the contents of its
> program folder afterwards.

> **The agent does not swap if nobody would start it again.** Before
> downloading it checks that a recovery action with *restart* is configured
> **and** that it also applies to a clean stop with an error code — which is
> exactly how it signs off after the swap. If either is missing it stays as it
> is and writes down which line is missing. An outdated running agent beats an
> up-to-date dead one.
>
> A service account may not reconfigure its own service, so an administrator
> sets this once (one line, it must not wrap):
>
> ```
> sc.exe failure deelpe-winagent reset= 600 actions= restart/5000/restart/30000/restart/120000//0
> sc.exe failureflag deelpe-winagent 1
> ```
>
> Under LocalSystem the service catches this up itself on every start.

> **The first version has to go onto the device by hand.** An agent can only
> replace itself if it already contains the code for it. One running a version
> from **before** self-update cannot see the central server's order at all:
> the agent list shows "not picked up" and nothing happens, however often you
> press. That one version goes the usual way (startup script, GPO, Intune, a
> manual copy) — from then on the central server rolls out.
>
> How to spot it: the agent reports (the "Last report" column is fresh) but
> stays on "update sent", and there is **no** line about the program in its log. An
> agent that tries and fails writes there.

### Another file server, with a dedicated service account

The enrollment command from the dashboard installs the service as
**LocalSystem**; then there is nothing else to do and self-update works right
away. Anyone using a dedicated account instead (gMSA or domain account — the
better choice on a domain controller) needs three commands afterwards, run
elevated:

```powershell
$exe = "C:\Program Files\deelpe\deelpe-winagent.exe"
& $exe rights grant --account "CORP\deelpe-svc"              # privileges + Event Log Readers
& $exe rights allow-self-update --account "CORP\deelpe-svc"  # may replace its own program
sc.exe failure deelpe-winagent reset= 600 actions= restart/5000/restart/30000/restart/120000//0
sc.exe failureflag deelpe-winagent 1
```

Without the first, local auditing stays silent (`set SACL … WIN32_ERROR(5)`) —
SMB access is recorded, local access is not. Without the second and third the
agent refuses updates and says so on the `self-update` sensor.

All three can be checked:

```powershell
& $exe rights show --account "CORP\deelpe-svc"
icacls "C:\Program Files\deelpe"
sc.exe qfailure deelpe-winagent
```

### Where the program comes from

Three routes into the central server's store, and all of them end there — from
there it reaches the devices by the routes below. Which one fits depends on a
single question: **who compiles**. Windows, macOS and the bare Linux program,
that is: the Linux `.deb` is not kept here and takes your own channel, see section 4.

| Who builds | Route | Effort per version |
|---|---|---|
| Every installation itself, from the cloned repository | `scripts/publish-agent.sh` | one command, then the dashboard |
| Nobody on site — the publisher builds once | signed release | *Check now* and *Fetch*, or automatic download |
| By hand, one-off or to roll back | upload in the browser | file dialog |

**The central server builds nothing itself, and that is deliberate.** It is a
runtime image with a single program in it — no compiler, no toolchain, no
source. Equipping it with those would mean that a system holding the alerts
and evidence of an entire workforce compiles and runs foreign code on a click
in the browser. A compromised dashboard account would then be a compromised
build server. Compiling happens where the compiler is; the central server only
distributes.

- **Built yourself, from the cloned repository:** `scripts/publish-agent.sh`
  builds the Windows agent and puts it straight into the store of your own central
  server — on the build machine itself, or with `DEELPE_SSH=user@host` on the
  server over there. The route for everyone who stays current with `git pull`
  — see [DEVELOPMENT.md](DEVELOPMENT.md).
- **Upload** under *Agents → Updates*. Without a signing key nothing
  else is needed. Once a public signing key is set (*Settings → Interfaces*,
  or compiled in), pick the program **together with its `.sig`** — the server
  refuses an upload that key did not sign, so an administrator login alone
  cannot hand every endpoint a program. Uploads and removals are in the
  audit log.

  **Upload first, then create the enrollment token.** The command carries the
  checksum of the program that was in place when the token was created and
  checks it on the device. Upload a new version afterwards and the command
  aborts with `checksum mismatch` — correct, but annoying. A new token costs
  nothing.
- **Fetch from a release.** Under *Settings → Interfaces* enter the repository
  (`owner/repo` for GitHub, or the full `https://` API address of your own
  Gitea) and the public signing key. The server fetches a release's files
  only from that same host — enter the Gitea under the name its `ROOT_URL`
  uses, since that is the host its download links name. For official builds
  use `dlprevent-dev/dlprevent`. The official Docker image includes the key.

Under *Settings → Interfaces*, two switches control how programs get onto the
server. Both default to off. When they go out to the devices is the rollout
plan.

1. **Watch for server and agent releases** checks at server startup and
   every six hours. *Agents → Updates → Check now* only refreshes the release details.
2. **Fetch signed agents automatically** downloads available programs during
   scheduled checks. It waits if the release is newer than the running server.
   Each signed version must match the numeric release tag. The server retries
   missing platforms on the next check and records attempts in the audit log
   as `release_auto_fetch`. Manual *Fetch* can stage a release ahead of the
   server upgrade.
3. **The rollout plan** (*Agents → Updates → Edit plan*) says when staged
   programs go out to supported Windows and Linux devices: by hand (the
   default), in a maintenance window, once at a set time, or right away. With
   both switches on and any plan but *By hand* or *Once at a time*, a
   compatible release reaches the fleet without confirmation. The Mac ZIP
   is available for installation. Update existing Macs manually or via MDM.

Up to 0.3.7 the third step was a switch, "Update agents from here". The first
start of a newer server turns *on* into *Right away* and *off* into *By hand*.

If the repository is **private** — a self-hosted Gitea usually is, and a
GitHub repository may well be — a **release access token** belongs in
*Settings → Interfaces* as well. Without it the server answers 404, including
for the files themselves. Read access is enough (on GitHub: a fine-grained
token with *Contents: read* on that one repository); it only goes to the
address entered there.

### Publishing a new version

For a full release, bump the workspace version and lockfile together,
commit them and run `scripts/stage-release.sh` with the signing keys and
Apple notarization settings described in the script. Attach the contents of
`dist/v<version>/` to a draft GitHub release tagged `vX.Y.Z`. Publish once
all files are present.

Publishing a stable GitHub release triggers `.github/workflows/server-image.yml`.
The tag must match `Cargo.toml`. The workflow publishes a Linux amd64/arm64
image at `ghcr.io/<owner>/<repository>:vX.Y.Z`. Only the release GitHub lists
as latest also gets the `latest` image tag. Allow Actions to write packages
and check the package visibility after the first run if anonymous pulls are
required. The workflow needs no agent signing key.

For a Windows-only release, this command builds, signs and attaches the EXE
and signature:

```bash
scripts/release-agent.sh                    # GitHub, signed in with `gh auth login`
GITEA_TOKEN=… scripts/release-agent.sh      # a Gitea of your own
```

Then in the dashboard *Agents → Updates → Check now → Fetch* — and it rolls
out by the plan there. Once, beforehand:

```bash
deelpe-sign keygen ~/.deelpe/release.key    # public key into the dashboard
```

Going via the release is deliberate. Uploading straight into the dashboard
would take an administrator account of the central server — and then a
password for the monitoring system would sit in a file on a development
machine. The git token only opens the repository, and the signature makes the
central server independent of who it trusts.

The signatures come from `deelpe-sign`, which is in this repository
(`cargo build -p deelpe-server`):

```bash
deelpe-sign keygen release.key                            # once; prints the public key
deelpe-sign sign release.key deelpe-winagent.exe 0.1.8    # writes deelpe-winagent.exe.sig
deelpe-sign pubkey release.key                            # the public key again
```

The `.sig` file states the file name, the version and the SHA-256, and the
signature covers all three. The server takes a program only into the slot it
was signed for, and **never a version older than the one it already held for
that slot** — a genuinely signed old build with a known hole is still an old
build, and deleting the program does not reset that. A bare signature over the
file, as written before 0.1.8, is no longer accepted: sign again.

**Update the central server before the agents.** A server older than 0.1.8
cannot read the new `.sig` and refuses every 0.1.8 program, from the release
and from the upload form alike.

The agents check the same statement once more before they replace
themselves, so the central server alone cannot hand the fleet a program: an
agent built by the release scripts carries the public key and swaps only to a
program signed for its slot, at a version not older than its own. Otherwise it
logs why and keeps running what it has. The server passes the statement along
with the program; an agent built without the key (your own `cargo build`,
`scripts/publish-agent.sh`) checks the checksum only, as before — and an agent
that has the key refuses such an unsigned build.

The official image compiles the DLPrevent release key in; a key in
*Settings → Interfaces* is then ignored, so one administrator login cannot
swap it. If you sign your own agents, build the image with
`--build-arg DEELPE_UPDATE_PUBKEY=<your public key>`, or with an empty value
to use the key from the settings.

Both files belong to the release. The **private** key stays with whoever
publishes — not in the repository, not on the central server; otherwise the
separation that makes the signature worth anything is gone. Without a key
stored, the central server fetches nothing, and it says so.

An enrolled agent can also fetch a new program by itself. Upload the EXE
under **Agents → Updates** and check the checksum shown there. From
then on there are two ways to send it out:

- **One agent — the `Update now` button** in its row in the agent list. It
  appears on agents that run something other than the uploaded program. Use
  this first: update one device, watch it come back, then do the rest. The
  order goes out with that agent's next report and clears itself once the
  agent runs the uploaded program.
- **All of them — the rollout plan** under **Agents → Updates → Edit plan**:
  in a maintenance window, once at a set time, or right away. *Start now*
  does not wait for the plan.

Either way the agent fetches the program over the same mTLS connection as
its report, verifies the checksum against the one the central announced,
replaces itself and restarts into the new program. Agents show up as
**update pending** in the agent list regardless — the button and the plan only
decide whether anything is sent, so the list is worth watching even if you
keep rolling out via GPO or Intune.

Three things to know before the first rollout:

- The restart runs through the service manager's **recovery action**. It is
  set up by `service install` and brought up to date at every
  `service start` — an agent installed before this version needs one
  `deelpe-winagent service start` (or a reboot) before it can update itself.
  Without it the agent replaces its program and then stays down.
- Every replacement is logged as a **service failure** in the Windows event
  log (exit code 100). That is how the restart is triggered; it is not an
  error you need to chase.
- If a new program does not come up, the service manager retries three
  times (after 5 s, 30 s and 120 s) and then stops. The agent shows as
  offline, and the previous version is still there as
  `deelpe-winagent.exe.old` — copy it back over `deelpe-winagent.exe` and
  start the service. The old copy is removed only once the new program has
  had a report accepted by the central, so it is still there for a program
  that starts and *then* fails.

If you prefer not to use a startup script, Group Policy Preferences work too:
a *File* item to copy the EXE and a *Scheduled Task* (run as SYSTEM, trigger
"at startup") to install and start the service.

**Distribute the CA with the same policy** — Computer Configuration →
Windows Settings → Security Settings → Public Key Policies → Trusted Root
Certification Authorities → import `deelpe-ca.pem`. Without it the dashboard
warns in the browser; the agents themselves pin the CA by fingerprint and do
not need it.

### Windows via Intune or SCCM

Package the EXE with the install script above as a Win32 app
(`IntuneWinAppUtil`). Sensible settings:

- **Install command:** `powershell.exe -ExecutionPolicy Bypass -File deelpe-install.ps1`
- **Uninstall command:** `"C:\Program Files\deelpe\deelpe-winagent.exe" service stop; ... service uninstall`
- **Detection rule:** file `C:\Program Files\deelpe\deelpe-winagent.exe`
  exists — or better, a script that checks the output of `--version`, so an
  update is detected (the EXE carries no file version).
- **Under [tamper protection](SERVER.md#tamper-protection)** both the uninstall
  and a new version of the package fail until the device is released. Update
  from the dashboard instead.
- **Context:** system, not user.

### Windows via Ansible

```yaml
- name: DLPrevent agent
  hosts: windows
  tasks:
    - name: Create directory
      ansible.windows.win_file:
        path: C:\Program Files\deelpe
        state: directory

    - name: Copy agent
      ansible.windows.win_copy:
        src: files/deelpe-winagent.exe
        dest: C:\Program Files\deelpe\deelpe-winagent.exe
      register: copied
      notify: restart deelpe

    - name: Install service
      ansible.windows.win_command: >
        "C:\Program Files\deelpe\deelpe-winagent.exe" service install
      args:
        creates: C:\ProgramData\deelpe

    - name: Service running and automatic
      ansible.windows.win_service:
        name: deelpe-winagent
        start_mode: auto
        state: started

  handlers:
    - name: restart deelpe
      ansible.windows.win_service:
        name: deelpe-winagent
        state: restarted
```

Enrollment stays out of the playbook on purpose — a token in a playbook is a
token in version control.

Check afterwards, across all machines:

```yaml
- name: Status
  ansible.windows.win_command: '"C:\Program Files\deelpe\deelpe-winagent.exe" status'
  register: st
  changed_when: false
- debug: var=st.stdout_lines
```

### macOS via MDM (Jamf, Intune, Kandji)

Three parts, and the third is the one people forget:

1. **App bundle** — deploy `DLPrevent.app` to `/Applications` as a package.
2. **Service** — the app installs it interactively, which does not work
   unattended. For MDM, have a post-install script place
   `/usr/local/bin/deelpe` and `packaging/ch.deelpe.daemon.plist` directly and
   load it with `launchctl bootstrap system …`. Remove the quarantine flag
   first (`xattr -d com.apple.quarantine` on both files): since macOS 27
   launchd refuses a quarantined plist.
3. **Full Disk Access** — this **cannot** be granted by script. It needs a
   **PPPC profile** (Privacy Preferences Policy Control) from the MDM,
   granting `SystemPolicyAllFiles` to `/usr/local/bin/deelpe` with its code
   requirement. Without that profile the service starts and sees nothing:
   `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`. Deploy the profile *before* the
   service, then it is allowed from the first start and no user is ever
   prompted.

Network blocking needs two more payloads, or every user gets two approval
dialogs: a **System Extensions** policy allowing team `<TEAMID>` /
`ch.deelpe.bar.filter`, and a **Content Filter** (Web Content Filter,
plugin type) with bundle identifier `ch.deelpe.bar`, filter data provider
bundle identifier `ch.deelpe.bar.filter`, filter sockets on, filter packets
off. The app must be the signed build (see "Network blocking" in section 2).

Enrollment again per device:
`sudo deelpe central enroll https://… <token> --ca-sha256 <fp>`.

### Linux via Ansible (or your own apt repo)

The **first install** does not come from the dashboard: the `.deb` travels the
way your other packages do. Updates afterwards can (section 4, "Updating and
uninstalling", from 0.1.4 on).

Build it with `scripts/build-agent-deb.sh` (see section 4 — the architecture
is the part that goes wrong silently). If you already run an internal apt
repository, put it in there and the whole job is `ansible.builtin.apt:
name=deelpe state=latest`. Without one, copy the file:

```yaml
- name: DLPrevent agent
  hosts: linux
  become: true
  tasks:
    - name: Copy package
      ansible.builtin.copy:
        src: files/deelpe_0.1.4-1_amd64.deb
        dest: /tmp/deelpe.deb
      register: copied

    - name: Install
      ansible.builtin.apt:
        deb: /tmp/deelpe.deb
      notify: restart deelpe

    - name: Service enabled and running
      ansible.builtin.systemd_service:
        name: deelpe
        enabled: true
        state: started

  handlers:
    - name: restart deelpe
      ansible.builtin.systemd_service:
        name: deelpe
        state: restarted
```

`apt` pulls `iproute2` along and starts the service. The play enables it all
the same: it costs nothing when the package already did, and it is what makes
the copy-the-binary route work as well.

Enrollment stays out of the playbook for the same reason as on Windows: a
token in a playbook is a token in version control.

Check afterwards, across all machines:

```yaml
- name: Status
  ansible.builtin.command: deelpe status
  register: st
  changed_when: false
- debug: var=st.stdout_lines
```

What to look for in that output is below, under "After the rollout".

### After the rollout: what to check

- Dashboard → Agents: every device online, with a plausible **address**.
  Agents that report `via <ip>` are on an older build that does not report its
  own addresses.
- The **version** column: as long as it is identical everywhere, it tells you
  nothing about who is out of date — worth watching when you update.
- Workstation role: sensor `etw` green. `rule <path>` in red means a relative
  rule path that an endpoint cannot resolve.
- Sensor `network cage` green. Red means the agent could not install its
  network filters for a program that had just read from a strict folder: the
  cage stays **open**, so that upload is no longer stopped. Reporting and
  the copy action are unaffected. See
  [TROUBLESHOOTING.md → Windows](TROUBLESHOOTING.md#windows).
- Run `trace --seconds 30` on one machine per Windows version, once.
- Linux: `systemctl is-active deelpe` on every host — an agent that never
  appears in the dashboard is nearly always a service that is not running,
  not a network problem. Then both sensors green (`fanotify`, `procnet` — a
  red `procnet` is usually a missing `ss`), and `journalctl -u deelpe | grep 'filesystems
  marked'` on one machine per filesystem layout. A protected folder on a
  filesystem missing from that line is not being watched.
- **After `learn_days` (7 by default): finish the learning phase.** It does
  not end by itself. Until it is finished an endpoint keeps unknown traffic
  silent and reports only strict folders, files that land in a protected
  folder and programs it cannot identify. Dashboard →
  Agents → **Finish learning** (per agent, or the button at the top for all
  of them); the expanded row says how long an agent has been waiting for
  review. File servers are not affected — their baseline ends by itself.

---

## 6. The central server gets a different address

Three things hang off the address, and you only have to touch the first two:

| What | Depends on it | Must be changed |
|---|---|---|
| Server certificate | `DEELPE_SERVER_NAMES` — the name from the agent URL must be in it, otherwise the TLS handshake fails | **yes** |
| Agent configuration | `url` in `central.json` on every device, and in `bootstrap.json` on the image of a non-persistent pool | **yes** |
| CA and agent certificates | do **not** depend on the address | no |

That is why moving is not a re-enrollment: as long as `DEELPE_DATA_DIR`
survives, the CA, its fingerprint and all agent certificates stay valid.

> With a DNS name in `DEELPE_SERVER_NAMES` and in the agent URL, an IP change
> is a non-event: repoint the DNS record, done. Everything below concerns the
> case where the **name** changes or an IP is entered directly.

### Procedure without downtime

**1. New address into the certificate, keep the old one.** Both at once, so
the agents can be moved over at leisure.

```bash
# Docker: adjust .env
DEELPE_SERVER_NAMES=dlp.company.local,10.0.0.10,10.0.5.10
docker compose up -d

# .deb: adjust /etc/deelpe-server/env
sudo systemctl restart deelpe-server
```

At startup the server issues a new certificate as soon as a name from the
list is missing — with the same CA. The fingerprint shown in the dashboard
does **not** change.

> **With [tamper protection](SERVER.md#tamper-protection) on, release the
> devices now**, while they still reach the server: `central.json` is locked and
> the service cannot be stopped. For the whole fleet, switch the protection off
> under **Agents → Protection** and on again after step 3. If the old address is
> already gone, every device needs its one-time code.

**2. Move the server** (new IP, firewall rules, DNS). Open the dashboard
under the new address and sign in — that also proves the certificate fits.

**3. Move the agents over.** The clean way is to enroll again (`central
remove`, then `enroll` with a new token) — but it is not necessary. Changing
the URL in the configuration is enough:

*Mac:*

```bash
sudo launchctl bootout system /Library/LaunchDaemons/ch.deelpe.daemon.plist
sudo sed -i '' 's#https://old:8444#https://new:8444#' /etc/deelpe/central.json
sudo launchctl bootstrap system /Library/LaunchDaemons/ch.deelpe.daemon.plist
deelpe central status
```

*Linux:*

```bash
sudo systemctl stop deelpe
sudo sed -i 's#https://old:8444#https://new:8444#' /etc/deelpe/central.json
sudo systemctl start deelpe
deelpe central status
```

*Windows (as administrator):*

```powershell
$exe = "C:\Program Files\deelpe\deelpe-winagent.exe"
Stop-Service deelpe-winagent
(Get-Content C:\ProgramData\deelpe\central.json) -replace 'https://old:8444','https://new:8444' |
  Set-Content C:\ProgramData\deelpe\central.json
& $exe service start
& $exe status
```

In every case the new address then shows up in `status`, and "Last report" in
the dashboard jumps within a minute. With many machines this is one line in
the Ansible playbook or the startup script from chapter 5.

**4. Verify, then drop the old address.** Only once no device in the agent
list is stale, remove the old name from `DEELPE_SERVER_NAMES`. The
certificate is **not** reissued automatically for that — it still contains
the old names, and the check only asks whether all required ones are present.
If the old name really has to go:

```bash
# Docker
docker compose exec server rm /var/lib/deelpe-server/server.pem /var/lib/deelpe-server/server.key
docker compose restart server
# .deb
sudo rm /var/lib/deelpe-server/server.pem /var/lib/deelpe-server/server.key
sudo systemctl restart deelpe-server
```

Do **not** touch `ca.pem` and `ca.key` while doing this.

**5. Do not forget the NAS boxes.** The syslog destinations on the devices
(Synology, QNAP, TrueNAS) point at the old address and have to be changed by
hand. The source in the dashboard is recognised by the NAS's *sender*
address — that does not change when the server moves, so the source stays.

### When it goes wrong anyway

| Symptom | Cause | Remedy |
|---|---|---|
| Agent reports "certificate verify failed" / "not reachable" | new name missing from the server certificate | add the name to `DEELPE_SERVER_NAMES`, restart the service |
| `CA fingerprint does not match` during enrollment | wrong address — or somebody in between | check the address; compare the fingerprint in the dashboard |
| Agent shows `expired` | out of contact for the whole last 30 days of the certificate; renewal needs one that still works | enroll again with a fresh token, then revoke + delete the old entry |
| All agents fail at once, their certificates are valid | server certificate expired (825 days). It is reissued **at startup**, once fewer than 30 days remain — a server running for years never gets there | restart the service; restarting once a year prevents it |
| `DEELPE_DATA_DIR` lost, no backup | CA gone | no recovery: new CA, enroll all agents again, delete the old entries |
