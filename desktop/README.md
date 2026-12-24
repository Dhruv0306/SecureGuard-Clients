# SecureGuard Desktop

Tauri shell wrapping `secureguard-core` directly, in-process. No HTTP, no backend
server. The one privileged operation, writing the hosts file, is done by a separate helper
(Phase 4), never by this app.

## Architecture

- `src-tauri/src/commands.rs`: plain functions (`do_scan`, `do_recent_scans`, `do_sync`)
  holding the actual logic, unit-tested directly without touching Tauri's IPC layer,
  plus thin `#[tauri::command]` wrappers around them.
- `src-tauri/src/main.rs`: app startup, resolves an OS-appropriate data directory
  (`%APPDATA%`/`~/Library/Application Support`/`~/.local/share`) for the signature
  database, distinct from the CLI's `secureguard.db`-in-cwd default.
- `src/`: plain HTML/CSS/JS frontend, no framework, no bundler. `window.__TAURI__` is
  injected globally (`withGlobalTauri: true` in `tauri.conf.json`), so there's nothing
  to `npm install` for the frontend itself, only the Tauri CLI. The files, in the order
  `index.html` loads them:
  - `tokens.css` and `shell.css`: the colours (a light and dark pair, chosen by the system setting), the font
    and every rule. See `docs/design-system.md`.
  - `icons.js`: the outline icons and the status line helper.
  - `scan-view.js`: wording (plain sentences, reasons, errors), checked under Node.
  - `view-model.js`: data for the screens (rows, chips, history rows, the signatures line).
  - `nav.js`: the sidebar and the hash that picks a view.
  - `scan-state.js`: the Scan screen's state, with no DOM.
  - `scan-screen.js`: draws the Scan screen from that state.
  - `panel.js`: the narrow layout's panel for what a scan checks.
  - `scan-controller.js`: connects the Scan screen to the commands.
  - `history-page.js`, `signatures-page.js` and `blocking-page.js`: one script for each of the other views.
  - `main.js`: start-up. It starts the views, links them and handles closing during a scan.
- `preview/`: runs the real page in a browser with made-up data, and makes the screenshots in
  `docs/images/`. Not part of the app. See `preview/README.md`.

## Views

The sidebar links to four views. Text from outside (file names, errors) is always set as text,
never as markup.

### Scan

Quick, Full and Custom are a radio group in the toolbar. **Quick** scans the places malware usually
lands first (Downloads, Desktop, Documents, temp and startup folders); untick a place to leave
it out. **Full** scans every drive and asks first. **Custom** scans the folders you add, with or
without subfolders, and **Check one file** gives one verdict. None has a time limit, and
**Cancel** stops a scan at any time, keeping what it found.

- Findings appear while the scan runs. When it ends, the headline and a line of counts say what
  was found, chips filter by place, and each flagged file is a row: malicious first, then
  suspicious, highest score first. A row opens in place to every reason in plain language, the
  path and the SHA-256.
- SecureGuard reports files. It does not quarantine or delete them yet.
- A scan and a signature sync do not run together. Closing the window during a scan asks first.
- Below 860 px wide the toolbar has two rows and what a scan checks opens as a panel from the
  bar. It closes with Escape, a click outside, or by moving focus out of it.

### History

The last 20 saved results, newest first. A single-file check saves its result whatever it is.
Folder scans (Quick, Full and Custom) save only the files they flag, so a clean scan adds nothing.
The list shows the file name, a short SHA-256, the verdict and the score; scan details are not saved.

### Site blocking

Blocks domains by writing the hosts file through a small privileged helper
(`docs/helper-security-model.md`). **Enable site blocking** starts the helper and the system asks you
to approve it (UAC on Windows, `pkexec` on Linux; an AppImage cannot start it). **Block** takes a
domain; the name is checked for syntax, not for whether the site exists. Tick domains (or **Select
all**) and choose **Unblock selected** to remove several at once; the calls run one at a time so the
hosts file is written in order.

### Signatures

Shows how many signatures there are and when they were last checked, and **Sync signatures**
fetches the threat-intel hashes. Sync needs the free abuse.ch Auth-Key
(<https://auth.abuse.ch/>). Paste it once in the **abuse.ch Auth-Key** field: it is saved in
`settings.json` in the app's data folder, next to the database, as plain text (anyone who can read
that folder can read the key, which is free and can be revoked). Saving checks only the key's format,
so a wrong key shows up at the next Sync as a failed feed. The page never shows the key again;
**Remove saved key** deletes it. A key in the environment wins over the saved one:
`ABUSE_CH_AUTH_KEY`, or `ABUSECH_AUTH_KEY`. With `cargo tauri dev` (a debug build) a `.env` file in
the repository is read too (copy `.env.example`); an installed build never reads a `.env`. Without a
key the status says what to do. A sync that starts less than 5 minutes after the last fetch is held
back, and the status says how long to wait. The time is kept in the app's database, so this holds
across restarts.

## Requirements

Rust toolchain (same as `core/`), plus Tauri's OS-level prerequisites: WebView2 on
Windows (usually already present), Xcode command line tools on macOS, `webkit2gtk` and
friends on Linux. See the [Tauri v2 prerequisites guide](https://v2.tauri.app/start/prerequisites/).

## Build and run

```bash
cd desktop
npm install
npm run dev
```

`npm run dev` opens a native window running the app directly against `src/`, no dev
server, no build step, since the frontend is plain static files.

## Testing

```bash
cd src-tauri
cargo test
```

The frontend is checked under Node, with no install step, from the repository root:

```bash
node --test "desktop/tests/**/*.test.js"
```

It covers the wording, the state and every view's behaviour on a small fake document, and also
checks the page itself: ids, tab order, colour tokens and contrast, target sizes, motion and the
documents (`desktop/tests/docs.test.js`, which fails when `docs/design-system.md` or this file
disagrees with the code). What it cannot show is how the page looks and feels in the real
WebView, so each PR also gets a manual checklist on Windows and Ubuntu.

The command layer's logic (`do_scan`, `do_recent_scans`, `do_sync` and the rest) is tested
directly in `src-tauri/src/commands.rs`, without Tauri's IPC. This is the automatable half of
Phase 3's test gate. The other half, "does the UI display it correctly", is a manual checklist, see
`docs/phase3-desktop-shell-plan.md`.
