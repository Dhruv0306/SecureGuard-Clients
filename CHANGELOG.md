# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 29/12/2026

### Added
- Desktop: the redesigned desktop app, with four views. **Scan** has Quick, Full and Custom, plain
  sentences for each stage, chips for each place and result rows that open in place to every
  reason, the path and the SHA-256; **Check one file** gives a verdict. **History** lists the last 20
  saved results. **Site blocking** shows whether the helper is running, blocks and unblocks domains
  and lets you tick several domains (or Select all) and unblock them together. **Signatures** shows
  the count, the last check, Sync and the abuse.ch key.
- Desktop: keyboard use throughout, with a visible focus ring, controls at least 36 px high,
  names for the icon-only navigation, and short motion (a press, a view fade, results rising in,
  a moving progress bar) that stops when the system asks for reduced motion.
- Desktop: a layout for windows narrower than 860 px (the window minimum is 720 px): two toolbar
  rows, icon-only navigation, and what a scan checks as a panel.
- Desktop: the bundled Hanken Grotesk font (SIL Open Font License), and a light and a dark theme with
  contrast-checked colours. The app follows the system's light or dark setting; there is no switch in
  the app. If the web view does not report a dark setting, the app stays light.
- Desktop: a Windows High Contrast (forced colours) layer: system colours for the focus ring, the
  checkboxes and the chosen states.
- Docs: `docs/design-system.md` (colour, type, layout, components, motion, accessibility, with
  screenshots), a preview harness in `desktop/preview/` that runs the real page with made-up data,
  and tests that fail when the documents and the code disagree.
- Helper (Linux and macOS): connections are accepted only from root and the user the helper was
  started for (`--allow-uid`, or `PKEXEC_UID` which pkexec sets), and a helper started with
  neither refuses to start. The app sends nothing to a helper socket that root does not own. On
  Linux the helper must be owned by root in a folder only root can write, and an AppImage is
  refused ("install the .deb").
- Desktop (Linux): "Enable site blocking" starts the privileged helper through polkit (`pkexec`)
  and waits up to 120 seconds for the password dialog and the helper. A dismissed dialog is
  reported as cancelled, and a missing `pkexec` or an approval that could not be obtained gets a
  plain message. A helper the app started is asked to quit when the app closes, as on Windows.
- Helper: a quit request (`{"quit":true}`) makes the helper answer and exit, and the helper now
  exits by itself after 30 minutes without a request. Neither changes who may connect. A client
  that connects and sends nothing no longer blocks the helper, and a request line is limited
  to 2 MB.
- Desktop (Windows): an "Enable site blocking" button starts the privileged helper through the
  Windows approval prompt and waits up to 10 seconds for it to answer; a helper the app started
  is asked to quit when the app closes. It is offered only when the install could not be
  changed by an ordinary program (an all-users install, not a per-user one); otherwise the page
  says to reinstall for all users. A helper started by hand is left running when the app closes.
- Desktop: when the helper is not running, blocking or unblocking a site now says so in plain
  words ("Site blocking is off: the privileged helper is not running.") instead of showing a raw
  connection error, and the section above the form shows whether site blocking is on.
- Release: a manual workflow, "Check attaching files to a draft release" (Actions tab, Run
  workflow), that creates a throwaway tag and a draft release for it, prints what GitHub reports
  about the draft, attaches sample files to it twice with the release's own script, checks the
  files and that it is still a draft, and deletes the draft and the tag. It takes about a
  minute and builds nothing.
- Release: a manual workflow, "Check the release signing key" (Actions tab, Run workflow), that
  imports the signing key from the repository secrets, proves it can sign and checks a sample
  signature, without making a release. The release itself now runs the same check first, as its
  own job before any build, so a bad secret fails in about a minute and not after the builds.
- Release: the privileged helper is built into the Windows installers and the Linux packages,
  as a Tauri sidecar. It comes from a release-only config (`tauri.release.conf.json`), so
  ordinary builds and CI never need the helper file. `scg-scan` is attached to each release as
  `scg-scan-<target>`.
- Desktop: a field in the Signatures view where the user pastes the free abuse.ch Auth-Key once,
  so Sync works in an installed app. The key is saved in `settings.json` in the app's data
  folder, next to the database. It is stored as plain text there, so anyone who can read that
  folder can read it; the key is free and can be revoked at auth.abuse.ch. The page never
  receives the key back, only whether one is saved and where it comes from.
- `ABUSECH_AUTH_KEY` is accepted as another name for `ABUSE_CH_AUTH_KEY` (the first wins when
  both are set).
- Sync: no feed fetch starts less than 5 minutes after the previous one, which is the limit
  abuse.ch asks for. The time of the last fetch is kept in the database, so the limit holds
  across restarts. It is per database, so the command line tool and the app, which use
  different databases, do not share it. When a sync is held back, the app and
  `scg-scan sync` say how long to wait. Fetches from `--feed-url` are not limited.
- Desktop: the scan screen. Scan a folder, run a Quick scan or a Full scan (which asks first), see
  progress and findings while it runs, and cancel at any time. "Likely malicious" files come first,
  then "Worth a look" files, and every finding lists why it was flagged in plain language. The Sync status now shows why a feed failed, not only that one did.
- Desktop: scan commands for the in-app scan (`scan_folder_cmd`, `scan_quick_cmd`, `scan_full_cmd`,
  `cancel_scan_cmd`, `exit_app_cmd`). One scan runs at a time, a second request is refused, progress
  goes out as `scan-progress` events carrying the new findings, and each finished or cancelled scan
  records its non-clean results to history in one transaction.
- Core: progress reports carry the findings recorded since the previous report
  (`Progress::new_findings`), so an app can show results while a scan runs. The final
  `ScanReport` stays authoritative: it is sorted and capped, and a finding recorded after the last
  report that was due appears only there.
- Core: quick and full scan targets. `quick_scan_roots()` lists the places malware usually lands
  (Downloads, Desktop, Documents, the temp folder, startup folders; only those that exist);
  `full_scan_roots()` is those followed by every fixed drive, and a folder already scanned as an
  earlier root is not scanned again. Neither `ScanOptions::quick()` nor
  `ScanOptions::full()` has a time limit (only `system()` keeps 5 minutes).
  CLI: `scg-scan scan-dir --quick` and `--full`.
- Core: scanning on a pool of worker threads (`ScanOptions::workers`, default half the cores, 1 to
  8; CLI `--workers N`). The report is the same for any count. A 256 MB byte budget bounds the
  file content held in memory at once.
- Core: a file identical to one already scanned in the same run (same SHA-256, name and folder
  score) reuses its result (`ScanReport::reused_results`, `ScanOptions::reuse_identical_results`).
- Core: a directory and system scan engine (`secureguard_core::dir_scan`) with a cancel flag,
  throttled progress, a findings cap, a time budget for system scans, and a report of what was
  scanned, flagged and skipped. Symlinks and junctions are not followed; system folders are
  skipped by name directly under a drive root; a folder chosen explicitly is never skipped.
- CLI: `scg-scan scan-dir <path> [--recursive] [--json]` and `scg-scan scan-dir --system`.
- Core: `storage::record_scans` records many results in one transaction.
- CI: a macOS job runs the core tests.

### Changed
- Desktop: every checkbox is drawn by the app (a muted edge, the accent when ticked) instead of the
  system's, so it follows the theme and looks the same everywhere.
- Desktop: the History view lists up to 20 saved results, each with an icon, a short SHA-256, the
  verdict word and the score.
- Docs: the README status and the desktop README are brought up to date, and the checksum step
  uses `sha256sum -c --ignore-missing checksums.txt`, so it works when you download one file.
- Release: the CLI binaries, checksums and signature are attached to the draft release by a
  tested script that makes upload calls only, instead of `softprops/action-gh-release`, whose
  update call on the draft was refused with "Resource not accessible by integration". The script
  never edits the release, so it cannot publish it, and it refuses a release that is not a draft.
  It looks for the draft up to three times, five seconds apart, because a list of releases can
  lag just after one is created, and when it still cannot find it, the error lists the releases
  it did see.
- Release: the signing steps use two tested scripts. A signing secret that cannot work (empty,
  a public key instead of the private key, a wrong passphrase) now fails with a message that
  says what to fix, instead of "gpg: no default secret key". The secrets reach the scripts
  through the environment, and the passphrase is no longer put on a command line.
- Release: the Windows setup installer (`-setup.exe`, NSIS) is now per machine, so it installs
  under Program Files. The helper has to be started with administrator rights from a folder
  that only administrators can write, and a per-user install folder is not one.
- Release: the signed `checksums.txt` now covers every file attached to the release (the
  installers and `scg-scan`) and lists plain file names, so
  `sha256sum -c --ignore-missing checksums.txt` works in the folder you downloaded to.
- Desktop: a `.env` file is now read only in debug builds (`cargo tauri dev`). An installed
  build never reads a `.env` from its working folder or a parent of it, and uses the key saved
  in the app or a real environment variable instead.
- The messages for a missing key and for a key abuse.ch rejects (HTTP 401 or 403) now mention
  the app's key field as well as `ABUSE_CH_AUTH_KEY`.
- The ransomware directory heuristic is computed once per folder instead of re-reading the
  folder for every file scanned (`dir_behavior::score_from_names`,
  `scoring::score_file_in_directory`). Existing functions keep their behavior.
- `recent_scans` breaks ties by insertion order, so newest-first is deterministic for rows
  written in the same second.
- Declared `rust-version` raised from 1.74 to 1.94 in `secureguard-core`,
  `secureguard-helper` and `secureguard-desktop`. The old value was never true for the
  committed `Cargo.lock`: `yara-x` and `wasmtime` need a much newer compiler and several other
  dependencies need edition 2024 manifests. A new `msrv` CI job runs
  `cargo check --workspace --locked` on Rust 1.94, so a dependency bump that raises the
  floor again fails CI instead of silently breaking older toolchains.

### Removed
- Release: macOS builds, for now. Bringing them back needs Apple signing and notarization, a
  safe place for the helper, and a Mac to test on. The standalone helper download is gone too:
  the helper ships inside the installers.
- Release: the AppImage, for now. On Ubuntu 26.04 (Wayland) it opens a blank window and stops with
  `Could not create default EGL display: EGL_BAD_PARAMETER`; the same build's `.deb` works. Install
  the `.deb` on Ubuntu and Debian.

### Fixed
- Core, desktop: signature sync works again. abuse.ch now requires a free Auth-Key and the old
  keyless URL answered HTTP 410, so no new signatures arrived. The default feed is MalwareBazaar's
  recent CSV export, with the key read from `ABUSE_CH_AUTH_KEY` (environment or a `.env` file, see
  `.env.example`). Without a key the sync makes no request and says what to do. The key is hidden
  in every error and in the stored source.
- Detection: a system scan of a developer machine flagged about 4.6% of files, nearly all
  legitimate. Four fixes (details and the Java follow-up in
  `docs/java-engine-false-positive-fixes.md`): `.jar` and `.msi` are no longer penalized for
  entropy because they are compressed by design; weak text patterns alone can no longer produce a
  verdict (cap 32 to 24); an ELF `.so`/`.ko`/`.node` or a Windows `.pyd`/`.node` with a matching
  header is no longer "extension masquerade"; and zip suspicious-entry points are added once, only
  for `.zip`, `.jar` and `.war` names, as in the Java engine (the port added them per entry for
  any zip-shaped file, so a driver archive scored 435 and was convicted).
- Desktop: every Tauri command was a plain `fn`, so it ran on the main thread and
  blocked all other commands until it returned (including `sync_signatures_cmd`, which
  does network I/O). All six commands are now `async fn` and run on Tauri's blocking
  thread pool.
- Signature feed requests had no timeout and used the library's default User-Agent. They
  now time out after 30 s, send a named `SecureGuard-Clients` User-Agent, and a 401 or
  403 reports that the feed may now require an Auth-Key.
- Desktop: `do_scan` held the signature-set lock while waiting for the database lock,
  and `do_sync` took the two locks in the opposite order, so a scan racing a sync could
  deadlock. The signature set is now an `Arc` snapshot: scans clone it under a momentary
  lock and no code path holds both locks at once.

### Security
- Helper: the named pipe had no explicit access control, so only elevated processes could
  connect and a normal desktop app was refused ("Access is denied"). It now allows SYSTEM,
  administrators and the interactive user, and nobody else (Windows). See
  `docs/helper-security-model.md`.
- Helper: the hosts-file writer wrote whatever domain string it received, so a name
  containing a newline could add arbitrary hosts entries. Hostnames are now checked by a
  `BlockedDomain` type that the writer requires, in the helper (which rejects the whole
  request if any entry is bad), and in the desktop app. A blocklist is limited to 5,000
  entries.

### Known limitations
- Folder scans (Quick, Full and Custom) save only the files they flag, so a clean scan adds
  nothing to History; only a single-file check saves a clean result.
- History shows the file name, a short SHA-256, the verdict and the score, not the time or the path.
- Saving an abuse.ch Auth-Key checks only its format; a wrong key shows up at the next Sync as a
  failed feed.
- Blocking checks that a domain name is well formed, not that the site exists.
- There is no AppImage in this release (see Removed). Linux is the `.deb` only, and it is the only Linux
  package that can enable site blocking.
- A scan can be cancelled but not paused.
- File names are shown as they are, so a name with right-to-left control characters can disguise
  its extension. This will be fixed.
- In a narrow window the navigation icons are in the top row but come after the bar in the
  keyboard order.
- The panel for what a scan checks, in a narrow window, has no close button; Escape, a click outside
  or moving focus away close it.

## [0.1.0] - 17/09/2026

Standalone, no-backend Rust detection engine plus desktop client and privileged helper.
First five phases of the [standalone clients plan](docs/standalone-native-clients-plan.md),
nothing tagged yet.

### Added
- `secureguard-core`: standalone detection engine, no server dependency. Hash-based
  signature matching, EICAR detection, YARA-X pattern matching, Shannon-entropy
  packer detection (gated to executable-like files), extension masquerade detection,
  ransomware extension/text-pattern/directory-behavior detection, rootkit binary/text
  detection, trojan filename signatures, weighted scoring capped at 100, ZIP/archive
  scanning including zip-bomb limits, all ported from `SecurityServiceImpl.java` with
  parity verified against the same scoring constants (Phase 1)
- Local SQLite storage: scan history, signature cache, blocked-domains table (Phase 1)
- `scg-scan` CLI: `scan` and `sync` subcommands, JSON output, persists every scan to
  history (Phase 1, history persistence fixed in Phase 3)
- Corpus validation test against real known-good archives (jq, ripgrep, shellcheck) and
  known-malware IOC hashes (WannaCry, NotPetya), fetched from the main repo's test data
  at a pinned commit and integrity-checked before use (Phase 1)
- Cross-engine CI: runs the Rust corpus test and the Java backend's
  `ScanAccuracyIT`/`ScanEvasionIT` against the same pinned commit in the same workflow
  run, so drift between the two engines on a known-labeled case surfaces directly
  (Phase 1)
- Live threat-intel sync (`sync_signatures`) against MalwareBazaar's recent-hashes feed,
  ported from `ThreatIntelSignatureService.java` with the same rolling-window-safe
  persistence (never loses a previously-learned hash) and per-feed error isolation. No
  background daemon, a one-shot function meant for the OS's own scheduler or a future
  desktop timer (Phase 2)
- `SignatureSet::load_from_cache`: loads persisted signatures plus the always-seeded
  EICAR hash before scanning starts (Phase 2)
- `secureguard-desktop`: Tauri shell wrapping `secureguard-core` directly, in-process,
  no HTTP, no backend server. File-picker-driven scanning, scan history view, manual
  signature sync with immediate in-memory reload (Phase 3)
- `secureguard-helper`: a genuinely separate, privileged process, the only thing that
  ever writes the OS hosts file. Ported hosts-file writer (marker-based rewrite,
  backup-before-write, restore-on-failure) from `system-agent/HostsFileWriter.java`.
  Talks to the desktop app over local IPC (named pipe on Windows, Unix domain socket
  elsewhere), event-driven, not polled (Phase 4)
- `blocked_domains` CRUD (`add_blocked_domain`/`remove_blocked_domain`/
  `list_blocked_domains`) and desktop commands (`block_domain_cmd`/`unblock_domain_cmd`/
  `list_blocked_domains_cmd`) with rollback on helper failure, so local state never
  claims a domain is blocked when the real hosts file wasn't actually updated (Phase 4)
- Release workflow (`release.yml`): triggered on `v*` tags, matrix build across
  Windows/macOS (arm64+x86_64)/Linux via the official `tauri-apps/tauri-action`,
  SHA-256 checksums, GPG-signed checksums file, all attached to a draft GitHub Release
  for manual review before publishing (Phase 5)
- `[workspace.package]` version, single source of truth across all three crates
  (`core`, `desktop/src-tauri`, `helper`), checked against the pushed tag before the
  release workflow builds anything (Phase 5)
- GPG release-signing key setup documentation and install instructions for Windows,
  macOS, and Linux; public key committed to the repo (Phase 5)

### Changed
- Repository split from the main `Dhruv0306/Antivirus` monorepo: the standalone clients
  don't share the `/api/**` contract with the web app, so there's no reason to keep
  them in the same repo, and the toolchain mismatch (Maven/npm vs. cargo/Node) cuts the
  other way, mixing them is more CI complexity, not less
- Repo `.gitignore` fixed twice: originally inherited the main repo's entire Java/Maven
  `.gitignore` by accident (including a generic Eclipse `bin/` rule that shadowed this
  project's own `core/src/bin/`), replaced with one correct for what this repo actually
  is

### Fixed
- **Detection parity:** known-hash and EICAR matches were scoring `THRESHOLD_MALICIOUS`
  (60) instead of the distinct `SCORE_KNOWN_HASH` (100); the verdict tier happened to
  still be correct, the numeric score didn't match `SecurityServiceImpl.java`
- **Detection parity:** entropy scoring had no gating at all originally, applied to
  every file; the Java engine only scores it for files that already look executable (by
  extension or MZ/ELF header), now matched exactly
- **Detection parity:** `ENTROPY_SAMPLE_BYTES` was an unverified guess (8192 bytes) from
  early implementation; the real value is 10 MB (`MAX_PATTERN_SCAN_BYTES`)
- **Detection parity:** the initial scoring engine only implemented 4 of 9 Java scoring
  signals (hash, entropy, generic pattern matching, zip); extension masquerade,
  ransomware extension/text/directory-behavior, rootkit, and trojan-name detection were
  entirely missing, found via a post-implementation checklist review against source,
  not by a test failure
- **Detection parity:** the composite score had no `min(100)` cap, several signals
  stacking could exceed 100 with no ceiling
- `zip_scan.rs`'s suspicious-extension list was an incomplete 10-entry bare-word subset
  of the real 27-entry, dot-prefixed `SUSPICIOUS_EXTENSIONS` set
- `storage::record_scan` existed and was unit-tested since Phase 1 but was never called
  from a real code path; `scg-scan scan` and the desktop app's scan command both
  reported a verdict and silently discarded it instead of recording history
- A hand-typed placeholder hash in a `signature_sync` test was 62 characters instead of
  64, causing a deterministic (not flaky) test failure, all hash fixtures switched to
  `.repeat(64)` construction to remove the whole bug class
- `list_blocked_domains` ordered by `added_at` (second resolution), risking a
  nondeterministic order if two domains were added within the same second in a test;
  switched to `rowid`, monotonic per insert
- `tauri-build`'s build script requires `icon.ico` to exist for any `cargo build` on
  Windows, not only packaging; placeholder icons committed instead of left as a manual
  pre-build step every contributor would otherwise have to remember
- `tauri.conf.json` has its own independent `version` field that only Tauri's own CLI
  syncs automatically from `Cargo.toml`, not a plain `cargo build`; `build.rs` now
  syncs it from `CARGO_PKG_VERSION` explicitly
- CI (`rust-ci.yml`) predated Phase 3's `desktop/src-tauri` workspace member and never
  installed Tauri's Linux system dependencies (GTK/WebKit via pkg-config), failing
  `cargo build --workspace` on a bare `ubuntu-latest` runner

[Unreleased]: https://github.com/Dhruv0306/SecureGuard-Clients/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Dhruv0306/SecureGuard-Clients/releases/tag/v0.2.0
[0.1.0]: https://github.com/Dhruv0306/SecureGuard-Clients/releases/tag/v0.1.0
