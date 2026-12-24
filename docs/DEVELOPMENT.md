# Development

## Requirements

- Xcode Command Line Tools (macOS app, `eslogger`/`nettop` sensors).
- Rust, stable channel per `rust-toolchain.toml`.
- Node and npm for `apps/web` (the Svelte interface, embedded into the server binary).
- A development Postgres with the `CREATEDB` right for the server's HTTP tests.
- For the Windows agent: `brew install mingw-w64` and
  `rustup target add x86_64-pc-windows-gnu` (see `.cargo/config.toml`).
- For the Linux sensors: `rustup target add x86_64-unknown-linux-gnu` for
  `cargo linux`, plus Docker to run them — see below.

## How it works

```
deelpe daemon (root)              DLPrevent.app / deelpe CLI (no root)
  eslogger  → file access    ─┐
  nettop    → bytes sent     ─┴→ correlation → warning → unix socket → table, export
```

On macOS the sensors are Apple's own tools (`eslogger`, `nettop`), so no
kernel extension and no entitlement are needed. On Windows they are event
tracing (Kernel-File, Kernel-Network), which likewise needs no driver.
On Linux it is `fanotify` in the kernel plus `ss` from
iproute2, for the same reason: the counter we need is one the kernel already
keeps. The service has no outbound network access of its own; the one
exception is the connection to a central server, once the device has been
enrolled. The menu-bar app reaches out only to the system resolver, for the
reverse DNS of a destination address (`HostResolver`). The IP reputation
check is not in the app: it has been the central server's job since
2026-09-08.

## Layout

| Path | Contents |
|---|---|
| `crates/deelpe-core` | Event model, configuration, correlation (platform-independent) |
| `crates/deelpe-sensors` | macOS: eslogger, nettop. Windows: ETW (Kernel-File, Kernel-Network). Linux: fanotify, `ss` |
| `crates/deelpe` | Service, CLI, unix socket protocol, export, link to the central server |
| `crates/deelpe-winagent` | Windows agent: workstation and file server roles |
| `crates/deelpe-server` | Central server: dashboard API, agents, syslog, Postgres |
| `apps/macos/DeelpeBar` | Menu-bar app (Swift) |
| `apps/web` | Central server interface (Svelte), embedded into the server binary |
| `packaging` | LaunchDaemon, LaunchAgent, systemd units, Dockerfile, .deb, .rpm |
| `integrations/wazuh` | Wazuh rules, the script that fetches the alerts, setup guide |

The access meter (a fixed emergency brake plus a learned baseline) and the
wire format between agent and central server live in `deelpe-core`: syslog
aggregation in the server and the Windows agent share the same logic, so that
NAS boxes and file servers behave alike.

## Building

CLI and service:

```bash
cargo build --release          # target/release/deelpe
```

The Linux agent as a package, from a Mac too (Docker, architecture spelled
out — see the script's header for why that matters):

```bash
scripts/build-agent-deb.sh [amd64|arm64]   # → dist/
```

The RPM for EL9 wraps the binary from that package and is built on an EL9
machine (`scripts/build-agent-rpm.sh`), see
[INSTALL.md](INSTALL.md#rpm-for-enterprise-linux-9).

macOS app (builds the service too, bundles it with the plists):

```bash
apps/macos/DeelpeBar/build.sh  # → apps/macos/DeelpeBar/build/DLPrevent.app
```

Central server with the embedded web interface:

```bash
(cd apps/web && npm ci && npm run build) && cargo build --release -p deelpe-server
```

Windows agent, cross-compiled from the Mac (alias in `.cargo/config.toml`):

```bash
cargo win-build                # target/x86_64-pc-windows-gnu/release/
```

### After a `git pull`: the new agent into your own central server

Anyone who clones the repository and builds it does not want to push the
freshly built agent through a file dialog in the browser. One command:

```bash
git pull && scripts/publish-agent.sh
```

It builds the Windows agent and puts it into the store of the running central
server. It then shows up in the dashboard under *Agents → Updates*, and the
agents fetch it when the rollout plan there says so.

It expects a central server from this repository's `docker-compose.yml`
(container `dlp-server-1`) on the machine you are building on. Other setups:

```bash
DEELPE_SSH=root@dashboard.example      scripts/publish-agent.sh   # server on another host
DEELPE_CONTAINER=my-central            scripts/publish-agent.sh   # other container
DEELPE_DATA_DIR=/var/lib/deelpe-server scripts/publish-agent.sh   # without Docker
DEELPE_DOCKER="sudo docker"            scripts/publish-agent.sh   # account not in the docker group
```

They combine: the central server usually runs on a Linux host while the
building happens on a workstation, so `DEELPE_SSH` plus, if need be,
`DEELPE_CONTAINER`. Over SSH the script copies the program to `/tmp` on the
server and stores it there with the same two steps as locally — beside it
first, then rename. It needs nothing on the far side but an SSH login that
may use `docker`.

Two things cost a run each the first time:

- **The container is not called `dlp-server-1` everywhere.** Compose names it
  after the directory the clone sits in, so a clone in `/opt/dlprevent` gives
  `dlprevent-server-1`. `docker ps --format '{{.Names}}'` on the server says
  which, and it goes into `DEELPE_CONTAINER`.
- **The variables have to reach the script.** On the same line as the call,
  or `export`ed beforehand. A terminal that wraps a pasted line turns it into
  an assignment that stays in your shell and a script that never sees it —
  and the script then quietly takes the local route with the default name.

```bash
export DEELPE_SSH=root@192.0.2.90 DEELPE_CONTAINER=dlprevent-server-1
scripts/publish-agent.sh
```

`scp` and `ssh` are two connections and therefore two password prompts;
`ssh-copy-id` once and there are none.

**Why SSH and not the dashboard's own upload.** `POST /api/binaries/windows`
wants an administrator session; an API key is read-only on four monitoring
paths (`auth::API_KEY_PATHS`) and cannot upload. An HTTP upload from the
development machine would therefore need the dashboard's administrator
password in a file — and with a second factor demanded it would not work
unattended at all. SSH is the access that already exists.

The file goes straight into the store, without signing in. That is not a hole:
whoever can run this script operates the central server anyway and could just
as well log in. A password for the monitoring system sitting in a file on a
development machine would be the worse answer to the same problem. The price
is a missing entry in the audit log — if you need that, keep uploading through
the browser.

**For installations that do not build themselves** there is the opposite
route: a signed release that every central server finds by itself
(`scripts/release-agent.sh`, [INSTALL.md](INSTALL.md)). Both end up in the
same store.

Docker image and packages: [INSTALL.md](INSTALL.md).

**amd64 from Apple Silicon without Rosetta.** `build-agent-deb.sh amd64` runs
the build in an emulated amd64 container. Docker Desktop and OrbStack emulate
through Rosetta; Colima's default VM (`vmType: vz`, `rosetta: false`) uses
QEMU, and there the linker dies with `SIGSEGV` (2026-09-24). Either start
Colima with `--vz-rosetta`, or cross-compile from a native arm64 container —
nothing emulated:

```bash
docker run --rm --platform linux/arm64 -v "$PWD":/src -v deelpe-deb-arm64:/target -v "$PWD/dist":/out \
  -w /src -e CARGO_TARGET_DIR=/target -e CARGO_INSTALL_ROOT=/target/tools \
  -e PATH=/target/tools/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  -e CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
  -e CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc -e AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar \
  -e PKG_CONFIG_ALLOW_CROSS=1 -e PKG_CONFIG_PATH=/usr/lib/x86_64-linux-gnu/pkgconfig \
  rust:1.90-slim-bookworm bash -euo pipefail -c '
    dpkg --add-architecture amd64 && apt-get update -qq
    apt-get install -y -qq dpkg-dev pkg-config gcc-x86-64-linux-gnu libc6-dev-amd64-cross libsqlite3-dev:amd64
    rustup target add x86_64-unknown-linux-gnu
    command -v cargo-deb >/dev/null || cargo install cargo-deb --quiet
    cargo deb -p deelpe --target x86_64-unknown-linux-gnu
    cp /target/x86_64-unknown-linux-gnu/debian/deelpe_*_amd64.deb /out/'
```

Colima also shares only your home folder with its VM: a file under `/tmp`
arrives in a container as an empty directory — pipe a script in over stdin
instead (`docker run -i … bash -s < script.sh`).

## Tests

```bash
cargo test --workspace && (cd apps/macos/DeelpeBar && swift test)
```

Wire formats are contracts, pinned in literal tests: service against app in
`crates/deelpe/tests/wire_format.rs` and the Swift tests, agent against
central server in `crates/deelpe-server/tests/central_wire.rs`. The central
server's HTTP tests need `DATABASE_URL` pointing at a development Postgres
with the `CREATEDB` right (only `central_wire.rs` runs without one); see
[SERVER.md](SERVER.md#development) for a local setup.
`crates/deelpe/tests/central_live.rs` runs only with `DEELPE_TEST_CENTRAL_*`
set, against a real instance, and is skipped otherwise.

The Wazuh integration has its own tests, which CI does not run:
`python3 integrations/wazuh/test_alerts.py` (needs `openssl`), and beside it
`test_rules.py` against a Wazuh 4.x manager and `test_wazuh5.py` against a
5.0 indexer. Run them after a change there, and after one to the fields of
`/api/alerts`.

**Whoever touches `crates/deelpe-winagent` or `crates/deelpe-sensors/src/windows`
runs `cargo win`.** Fourteen of the Windows agent's sixteen modules carry
Windows-only code, and three of them (`quarantine`, `rights`, `service`) do not
exist off Windows at all; `cargo check` and `cargo test` on a development machine
therefore never type-check the bulk of it. Without the target build, any
change there is blind.

**The same for `crates/deelpe-sensors/src/linux`: run `cargo linux`.** All its
modules are `cfg(target_os = "linux")`, so a Mac build does not read them
either (`rustup target add x86_64-unknown-linux-gnu`, no linker needed).

Type-checking is not running, though — fanotify needs a real kernel and
root. Docker, which is how the sensors were checked out in the first place
(2026-09-12); the `nc` must **not** have `-N`, or the connection is gone
before the network sensor polls again:

```bash
docker volume create dlp-linux-target
docker run --rm --privileged -v "$PWD":/src -v dlp-linux-target:/target -w /src \
  -e CARGO_TARGET_DIR=/target rust:1.90-slim-bookworm bash -c '
  export PATH=/usr/local/cargo/bin:$PATH
  apt-get update -qq && apt-get install -y -qq libsqlite3-dev iproute2 netcat-openbsd
  cargo test -p deelpe-sensors && cargo build -p deelpe
  ip link add dummy0 type dummy && ip addr add 10.99.0.1/24 dev dummy0 && ip link set dummy0 up
  mkdir -p /srv/GL && head -c 2000000 /dev/urandom | base64 > /srv/GL/zahlen.csv
  /target/debug/deelpe daemon & sleep 3
  /target/debug/deelpe watch add /srv/GL && sleep 2
  (nc -l -s 10.99.0.1 -p 9999 >/dev/null &) && sleep 1
  nc 10.99.0.1 9999 < /srv/GL/zahlen.csv & sleep 15
  /target/debug/deelpe status && /target/debug/deelpe alerts'
```

One alert has to come out of that. If it does not, `deelpe status` says
which sensor is red, and the first log line says which filesystems fanotify
got a mark on.

**The network cage (`linux/cage.rs`) cannot run in that container**: Docker
Desktop's VM kernel has no `nft_socket` and no `INET_DIAG_DESTROY`
(checked 2026-09-15). A VM with a stock kernel can — OrbStack's works:

```bash
orb create debian:bookworm dlp-cage-test
orb run -m dlp-cage-test -u root bash -c '
  apt-get update -qq && apt-get install -y -qq curl build-essential pkg-config libssl-dev libsqlite3-dev nftables iproute2
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  cd '"$PWD"' && CARGO_TARGET_DIR=/root/target ~/.cargo/bin/cargo test -p deelpe-sensors cage -- --include-ignored --test-threads=1'
```

The two ignored tests cage a real shell and cut a real connection; they need
root and leave nothing behind.

The open guard (`linux/guard.rs`) needs the same real kernel and root; the
container from above is enough (`CONFIG_FANOTIFY_ACCESS_PERMISSIONS`). With
the daemon from that recipe running:

```bash
  apt-get install -y -qq jq procps
  mkdir -p /root/.ssh/sub && echo k > /root/.ssh/sub/id && echo k > /tmp/free
  jq '.guarded=[{"path":"/root/.ssh","processes":["hermes"]}]' /etc/deelpe/config.json > /tmp/c && mv /tmp/c /etc/deelpe/config.json
  pkill -x deelpe; /target/debug/deelpe daemon & sleep 3
  cat /root/.ssh/sub/id                               # allowed: not an agent
  # A shell named hermes, and `; true` so it forks cat instead of becoming it:
  bash -c 'exec -a hermes bash -c "cat /root/.ssh/sub/id; true"'   # Operation not permitted
  time cat /tmp/free                                   # unmarked: no delay
  /target/debug/deelpe alerts                          # one denied alert
  pkill -x deelpe; cat /root/.ssh/sub/id               # nothing hangs after the stop
```

Bitdefender: add an exception for `/usr/local/bin/deelpe`.

## Migrations

`crates/deelpe-server/migrations/*.sql` are applied once and then frozen.
SQLx stores a checksum per migration in `_sqlx_migrations` and compares it at
every start; the checksum covers the **whole file**, comments included. Edit
an applied migration and every central server that already ran it refuses to
start with `migration N was previously applied but has been modified` — the
operator's, not just yours, and there is nobody at that installation to
repair the table by hand.

So: a change to the schema is a new file, never an edit to an old one. That
includes rewording a comment. This is why the comments in the applied
migrations are still German and have to stay that way: translating them
changed the checksums and stopped the lab server (2026-09-11). A new
migration file is written in English like everything else.

German also still lingers in a scattering of **test assertion messages**
across the workspace (`mail.rs`, `wfp.rs`, `enforce.rs` and others). Those
are not frozen — translate them when you next touch the test.

## Branches and CI

Work happens on `dev`; `main` carries what has been released. A pull request
from `dev` to `main` merges it, and `main` takes nothing else.

`.github/workflows/ci.yml` runs on every push and pull request to either
branch, in four jobs: the workspace (`cargo fmt --check`, `cargo clippy`
with `-D warnings`, and `cargo test` against a Postgres service container),
the Windows agent (`cargo clippy` with `-D warnings` on the same target
triple as `cargo win`), the quarantine test on a real Windows runner (NTFS
handles and access lists), and `apps/web` (`npm test`, `tsc --noEmit`,
`npm run build`).

`.github/workflows/server-image.yml` builds the server image for amd64 and
arm64 and pushes it to `ghcr.io` when a release is published.

CI uses the current stable Rust, so a new release can bring a new clippy
lint that a development machine one version behind does not show yet.
`rustup update` first when CI disagrees with you.

The Swift tests are not part of it — they need a macOS runner. Run them
locally, as above.
