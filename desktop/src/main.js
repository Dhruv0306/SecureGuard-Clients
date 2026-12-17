// No bundler, no npm frontend dependencies: window.__TAURI__ is injected
// globally by Tauri (withGlobalTauri: true in tauri.conf.json), exposing
// both `core.invoke` (calls into commands.rs), `event.listen` (scan progress)
// and `dialog.open` / `dialog.confirm` (the native pickers and prompts)
// without needing to import anything. The wording, sorting and formatting
// live in scan-view.js (window.ScanView) so they can be checked under Node.

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const { open, confirm } = window.__TAURI__.dialog;
const V = window.ScanView;

// Shows the view named in the URL hash and follows it (nav.js).
window.Nav.start(window);

const domainInput = document.getElementById("domain-input");
const blockDomainBtn = document.getElementById("block-domain-btn");
const domainStatus = document.getElementById("domain-status");
const blockedDomainsList = document.getElementById("blocked-domains-list");
const helperStatusEl = document.getElementById("helper-status");
const enableHelperBtn = document.getElementById("enable-helper-btn");

const log = (...args) => console.error(...args);
const historyPage = window.HistoryPage.start({ doc: document, invoke, log });

refreshBlockedDomains();
refreshHelperStatus();

async function refreshBlockedDomains() {
    try {
        const domains = await invoke("list_blocked_domains_cmd");
        renderBlockedDomains(domains);
    } catch (err) {
        console.error("failed to load blocked domains:", err);
    }
}

function renderBlockedDomains(domains) {
    blockedDomainsList.innerHTML = "";
    for (const domain of domains) {
        const li = document.createElement("li");
        li.className = "domain-item";

        const label = document.createElement("span");
        label.textContent = domain;
        li.appendChild(label);

        const unblockBtn = document.createElement("button");
        unblockBtn.textContent = "Unblock";
        unblockBtn.className = "unblock-btn";
        unblockBtn.addEventListener("click", () => unblockDomain(domain));
        li.appendChild(unblockBtn);

        blockedDomainsList.appendChild(li);
    }
}

// Asks the backend whether site blocking is on or can be turned on, and shows
// it above the blocked-domains form. A failed call reads as "unknown".
async function refreshHelperStatus() {
    let status = null;
    try {
        status = await invoke("helper_status_cmd");
    } catch (err) {
        status = null;
    }
    const panel = V.helperPanel(status);
    helperStatusEl.textContent = panel.text;
    enableHelperBtn.hidden = !panel.showEnable;
}

enableHelperBtn.addEventListener("click", async () => {
    enableHelperBtn.disabled = true;
    helperStatusEl.textContent = "Waiting for your approval\u2026";
    try {
        await invoke("enable_blocking_cmd");
        await refreshHelperStatus();
    } catch (err) {
        // Declined, refused or timed out: the error text says which, and the
        // button stays so the user can try again.
        helperStatusEl.textContent = String(err);
    } finally {
        enableHelperBtn.disabled = false;
    }
});

async function unblockDomain(domain) {
    domainStatus.textContent = `Unblocking ${domain}\u2026`;
    try {
        await invoke("unblock_domain_cmd", { domain });
        domainStatus.textContent = `Unblocked ${domain}`;
        await refreshBlockedDomains();
    } catch (err) {
        // block_domain_cmd/unblock_domain_cmd roll back their DB change on
        // helper failure (see desktop/src-tauri/src/commands.rs), so a
        // failure here means the domain's active state is unchanged, not
        // left inconsistent, refreshing still shows the accurate list.
        domainStatus.textContent = V.domainFailureText("unblock", domain, err);
        await refreshBlockedDomains();
        await refreshHelperStatus();
    }
}

blockDomainBtn.addEventListener("click", async () => {
    const domain = domainInput.value.trim();
    if (!domain) {
        return;
    }

    blockDomainBtn.disabled = true;
    domainStatus.textContent = `Blocking ${domain}\u2026`;

    try {
        await invoke("block_domain_cmd", { domain, reason: null });
        domainStatus.textContent = `Blocked ${domain}`;
        domainInput.value = "";
        await refreshBlockedDomains();
    } catch (err) {
        domainStatus.textContent = V.domainFailureText("block", domain, err);
        await refreshHelperStatus();
    } finally {
        blockDomainBtn.disabled = false;
    }
});

domainInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
        blockDomainBtn.click();
    }
});

// --- Folder, quick and full scan ---------------------------------------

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
