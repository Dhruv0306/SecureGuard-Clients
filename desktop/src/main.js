// No bundler, no npm frontend dependencies: window.__TAURI__ is injected
// globally by Tauri (withGlobalTauri: true in tauri.conf.json). This file only
// starts the views and links them; each view has its own script.

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const { open, confirm } = window.__TAURI__.dialog;

// Shows the view named in the URL hash and follows it (nav.js).
window.Nav.start(window);

const log = (...args) => console.error(...args);
const historyPage = window.HistoryPage.start({ doc: document, invoke, log });
window.BlockingPage.start({ doc: document, invoke, log });

// The database is locked while a sync fetches, so a scan and a sync never run
// together: each screen is told when the other one is running.
let scanScreen = null; // started below, before anything can click Sync
const signatures = window.SignaturesPage.start({
    doc: document,
    invoke,
    now: () => new Date(),
    log,
    onSyncChange: busy => {
        scanScreen.setBusy(busy);
        if (!busy) scanScreen.refreshStatus();
    },
});

scanScreen = window.ScanController.start({
    doc: document,
    invoke,
    listen,
    dialog: { open, confirm },
    matchMedia: query => window.matchMedia(query),
    now: () => new Date(),
    refreshHistory: historyPage.refresh,
    onScanChange: scanning => signatures.setScanning(scanning),
    log,
});

// Events from the Rust side. Registered once, at startup.
(async () => {
    // Closing the window during a scan is stopped on the Rust side; ask here.
    await listen("close-blocked-by-scan", async () => {
        const exit = await confirm("A scan is running. Cancel it and exit?", {
            title: "SecureGuard",
            kind: "warning",
        });
        if (exit) {
            await invoke("cancel_scan_cmd");
            await invoke("exit_app_cmd");
        }
    });
})().catch((err) => console.error("failed to register scan events:", err));
