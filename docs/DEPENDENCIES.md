# Dependencies

Every package this project pulls in directly, grouped by the artifact that
ships it. Purpose: before updating an app, see which packages that update
touches.

Snapshot: 2027-01-02, workspace version 0.5.5. Declared = the range in the
manifest, Resolved = what `Cargo.lock` / `package-lock.json` currently pin.
Regenerate with the commands at the bottom.

Transitive packages are not listed: 417 crates in `Cargo.lock`, 87 entries in
`apps/web/package-lock.json`.

## Artifacts

| Artifact | Manifest | Runs on |
|---|---|---|
| `deelpe` (CLI/agent) | `crates/deelpe/Cargo.toml` | macOS, Linux |
| `deelpe-winagent` (service) | `crates/deelpe-winagent/Cargo.toml` | Windows |
| `deelpe-server` (central) | `crates/deelpe-server/Cargo.toml` | Linux / Docker |
| `deelpe-web` (dashboard UI) | `apps/web/package.json` | compiled into the server binary |
| `DeelpeBar` (menu bar) | `apps/macos/DeelpeBar/Package.swift` | macOS 14+ |

Two crates are libraries only, shared by the agents and the server:
`deelpe-core` and `deelpe-sensors`.

## Workspace-wide (`Cargo.toml`, `[workspace.dependencies]`)

Bumping one of these hits **every** crate that lists it — see the reverse
index below.

| Package | Declared | Resolved | Features |
|---|---|---|---|
| anyhow | 1 | 1.0.104 | |
| serde | 1 | 1.0.230 | derive |
| serde_json | 1 | 1.0.157 | |
| thiserror | 1 | 1.0.69 | |
| tokio | 1 | 1.55.0 | rt-multi-thread, macros, process, io-util, net, time, sync, signal |
| tracing | 0.1 | 0.1.44 | |
| regex | 1 | 1.13.1 | |
| tracing-subscriber | 0.3 | 0.3.23 | env-filter |
| chrono | 0.4 | 0.4.45 | serde |

Rust toolchain: `stable` (`rust-toolchain.toml`), MSRV `1.90`, edition 2021.

## deelpe-core (library — feeds all three agents and the server)

Workspace: anyhow, serde, serde_json, thiserror, chrono, tracing, regex. Plus
`unicode-normalization` 0.1 (0.1.25).

Behind the `extract` feature (agents only), the text of a file for the content
rules. These read untrusted files, so their security releases matter:

| Package | Declared | Resolved | Features |
|---|---|---|---|
| zip | 9 | 9.10.1 | deflate-flate2-zlib-rs (no default) |
| quick-xml | 0.42 | 0.42.0 | |
| lopdf | 0.48 | 0.48.0 | no default |

Behind the `net` feature (agents only; the server does not enable it). `ring`
and `sha2` sit in the smaller `signing` feature (release signatures), which
`net` includes and the server enables by itself. `net` also brings the
workspace `tokio`:

| Package | Declared | Resolved | Features |
|---|---|---|---|
| reqwest | 0.13 | 0.13.4 | rustls, json (no default) |
| rcgen | 0.14 | 0.14.10 | ring, pem (no default) |
| rustls-pki-types | 1 | 1.15.1 | std |
| sha2 | 0.11.0 | 0.11.0 | |
| ring | 0.17 | 0.17.14 | |
| x509-parser | 0.18 | 0.18.1 | |
| time | 0.3 | 0.3.55 | |
| tracing-subscriber | 0.3 | 0.3.23 | |

## deelpe-sensors (library — both agents)

Workspace: anyhow, serde_json, tokio, tracing, chrono. Plus `deelpe-core`.

| Package | Declared | Resolved | Target |
|---|---|---|---|
| async-trait | 0.1 | 0.1.92 | all |
| libc | 0.2 | 0.2.192 | `cfg(target_os = "linux")` |
| sha2 | 0.11 | 0.11.0 | `cfg(target_os = "linux")` |
| rusqlite | 0.39 | 0.39.0 | `cfg(target_os = "linux")` |
| windows | 0.62.2 | 0.62.2 | `cfg(windows)` |

`libc` covers the raw syscalls around fanotify (`fanotify_init`,
`fanotify_mark`, `open_by_handle_at`, `fstat`, `fstatfs` and the like);
`sha2` gives a Linux process its identity, since there is no signature the
kernel would vouch for; `rusqlite` reads the Hermes sessions (`state.db`) and
links the system SQLite, so building needs `libsqlite3-dev`.

`windows` features here: Win32_Foundation, Win32_System_Diagnostics_Etw,
Win32_System_Diagnostics_ToolHelp, Win32_System_Time, Win32_System_Threading,
Win32_Storage_FileSystem, Win32_Security, Win32_Security_WinTrust,
Win32_Security_Cryptography.

## deelpe (CLI/agent, macOS + Linux)

Workspace: anyhow, serde, serde_json, tokio, tracing, tracing-subscriber,
chrono. Plus `deelpe-core` (features `net`, `extract`) and `deelpe-sensors`.

| Package | Declared | Resolved | Note |
|---|---|---|---|
| clap | 4 | 4.6.6 | derive |
| owo-colors | 4 | 4.4.0 | terminal colour |
| comfy-table | 7 | 7.2.2 | terminal tables |
| libc | 0.2 | 0.2.192 | |
| sha2 | 0.11.0 | 0.11.0 | |
| tempfile | 3 | 3.27.0 | dev-dependency only |

## deelpe-winagent (Windows service)

Workspace: anyhow, serde, serde_json, tokio, tracing, chrono. Plus
`deelpe-core` (features `net`, `extract`) and `deelpe-sensors`.

| Package | Declared | Resolved | Target |
|---|---|---|---|
| clap | 4 | 4.6.6 | all |
| quick-xml | 0.42 | 0.42.0 | all |
| sha2 | 0.11 | 0.11.0 | all |
| windows | 0.62.2 | 0.62.2 | `x86_64-pc-windows-gnu` |
| windows-service | 0.8.1 | 0.8.1 | `x86_64-pc-windows-gnu` |

`windows` features here (different set than deelpe-sensors):
Win32_Foundation, Win32_Security, Win32_Security_Authorization,
Win32_System_EventLog, Win32_System_Threading, Win32_System_SystemServices,
Win32_System_SystemInformation, Win32_Security_Authentication_Identity,
Win32_NetworkManagement_NetManagement, Win32_Storage_FileSystem,
Win32_Storage_InstallableFileSystems, Win32_System_Pipes,
Win32_System_Registry, Win32_NetworkManagement_WindowsFilteringPlatform,
Win32_NetworkManagement_IpHelper, Win32_System_Rpc.

After touching this crate or `crates/deelpe-sensors/src/windows`, run
`cargo win` — a host `cargo check` does not typecheck these modules.
Build toolchain: mingw-w64 plus the `x86_64-pc-windows-gnu` rustup target.

## deelpe-server (central server)

Workspace: anyhow, serde, serde_json, tokio, tracing, tracing-subscriber,
chrono. Plus `deelpe-core` (feature `signing`, without `net`).

| Package | Declared | Resolved | What it carries |
|---|---|---|---|
| axum | 0.8 | 0.8.9 | HTTP (macros, json, http1) |
| hyper | 1 | 1.11.1 | server, http1 |
| hyper-util | 0.1 | 0.1.20 | server, server-auto, service, tokio, http1 |
| tower | 0.5 | 0.5.3 | util |
| tower-http | 0.7 | 0.7.1 | cors, trace |
| sqlx | 0.9 | 0.9.0 | Postgres (runtime-tokio, tls-rustls, uuid, chrono, json, migrate, macros) |
| rustls | 0.23 | 0.23.47 | ring, std, tls12 |
| tokio-rustls | 0.26 | 0.26.5 | ring |
| rustls-pki-types | 1 | 1.15.1 | std |
| rcgen | 0.14 | 0.14.10 | x509-parser |
| x509-parser | 0.18 | 0.18.1 | agent certificates |
| ring | 0.17 | 0.17.14 | ed25519 release signatures |
| argon2 | 0.6 | 0.6.0 | password hashes (getrandom) |
| hmac | 0.13 | 0.13.0 | TOTP (RFC 6238) |
| sha1 | 0.11 | 0.11.0 | TOTP |
| sha2 | 0.11 | 0.11.0 | |
| qrcode | 0.14 | 0.14.1 | svg, no default |
| webauthn-rs | 0.5 | 0.5.5 | passkeys — **links OpenSSL dynamically** |
| reqwest | 0.13 | 0.13.4 | AbuseIPDB, single sign-on, release check, assistant (rustls-no-provider, json, form) |
| base64 | 0.22 | 0.22.1 | single sign-on (ID token, PKCE), release signature sent to the agents |
| lettre | 0.11 | 0.11.26 | SMTP (smtp-transport, builder, tokio1, tokio1-rustls-tls, hostname) |
| rust-embed | 8 | 8.12.0 | serves the built dashboard |
| mime_guess | 2 | 2.0.5 | |
| uuid | 1 | 1.26.0 | v4, serde |
| rand | 0.10 | 0.10.2 | |
| clap | 4 | 4.6.6 | derive, env |
| tokio-util | 0.7 | 0.7.19 | |
| time | 0.3 | 0.3.55 | |
| chrono-tz | 0.10.4 | 0.10.4 | std, no default |

Two crypto constraints worth keeping in mind when bumping:

- `reqwest` uses `rustls-no-provider`; the provider (ring) is installed in
  `main.rs`. The full feature set would drag in aws-lc-rs and the build image
  would then need cmake.
- `webauthn-rs` is the only dynamic OpenSSL link — the Docker image and the
  `.deb` need `libssl3t64` / `libssl3` for it.

## deelpe-web (dashboard UI)

Compiled into the server binary via `rust-embed`, so a UI update means
rebuilding the server image — see the Docker build below.

| Package | Declared | Resolved | Kind |
|---|---|---|---|
| svelte | ^5.57.0 | 5.57.0 | devDependency |
| @sveltejs/vite-plugin-svelte | ^7.3.0 | 7.3.0 | devDependency |
| vite | ^8.2.5 | 8.4.6 | devDependency |
| typescript | ^7.0.2 | 7.0.2 | devDependency |

No runtime dependencies. Tests run on the Node built-in test runner
(`node --test`), no framework.

## DeelpeBar (macOS menu bar app)

`Package.swift`, swift-tools-version 5.9, platform macOS 14+. **No external
packages** — targets `DeelpeProtocol`, `DeelpeBar`, `DeelpeFilter` and
`DeelpeCageRelay` only, plus the test target. Updating it means updating
Swift/Xcode, nothing else.

## System and runtime packages

| Where | Package | Version | Note |
|---|---|---|---|
| `packaging/docker/Dockerfile` | `node` | 24-alpine | UI build stage |
| | `rust` | 1-trixie | server build stage |
| | `debian` | trixie-slim | runtime base |
| | `ca-certificates`, `libssl3t64` | from trixie | libssl for webauthn-rs |
| `docker-compose.yml` | `postgres` | 18 | the server needs 18 or newer |
| `.deb` server (`[package.metadata.deb]`) | `$auto`, `adduser` | | `$auto` resolves libssl3 |
| `.deb` agent (`[package.metadata.deb]`) | `$auto`, `iproute2`, `nftables` | | `ss` for the network sensor, `nft` for the network cage; `$auto` does not find them, they are not libraries. It does resolve `libsqlite3-0` |
| `.rpm` agent (`packaging/deelpe.spec`) | `iproute`, `nftables`, `sqlite-libs` | | the same three on EL9 |
| Windows cross build | mingw-w64 | brew | plus rustup target `x86_64-pc-windows-gnu` |
| Linux check on the Mac | — | | rustup target `x86_64-unknown-linux-gnu`, `cargo linux`; the tests need a real kernel, see DEVELOPMENT.md |

## Reverse index — one bump, how many artifacts

| Package | deelpe | winagent | server |
|---|---|---|---|
| anyhow, serde_json, tokio, tracing, chrono | ✅ | ✅ | ✅ |
| serde | ✅ | ✅ | ✅ |
| tracing-subscriber | ✅ | ✅ (via core/net) | ✅ |
| thiserror, unicode-normalization, regex (via deelpe-core) | ✅ | ✅ | ✅ |
| clap | ✅ | ✅ | ✅ |
| sha2 | ✅ | ✅ | ✅ |
| reqwest, rcgen, rustls-pki-types, ring, x509-parser, time | ✅ (core/net) | ✅ (core/net) | ✅ (direct) |
| zip, quick-xml, lopdf | ✅ (core/extract) | ✅ (core/extract) | — |
| async-trait (via deelpe-sensors) | ✅ | ✅ | — |
| libc | ✅ | — | — |
| rusqlite (via deelpe-sensors) | ✅ (Linux) | — | — |
| windows | — | ✅ | — |

So: a `tokio` or `serde` bump means rebuilding and re-testing all three
binaries plus the Windows target build. A `sqlx`/`axum`/`webauthn-rs` bump
only touches the server. A `windows`/`windows-service` bump only touches the
Windows agent — and can only be verified with `cargo win`.

## Regenerating this list

```sh
cargo tree --depth 1 -e normal --workspace          # direct crates, resolved
cargo tree --depth 1 -e normal -p deelpe-sensors \
  --target x86_64-pc-windows-gnu                    # the Windows-only ones
cargo tree --depth 1 -e normal -p deelpe-sensors \
  --target x86_64-unknown-linux-gnu                 # the Linux-only ones
cargo update --dry-run                              # what would move
cd apps/web && npm outdated                         # UI packages
```

`cargo tree` needs `--target x86_64-pc-windows-gnu` to show anything under
`cfg(windows)`; on a Mac those dependencies are otherwise invisible.
