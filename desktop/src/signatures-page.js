// The Signatures view: the status line, Sync and the abuse.ch key. A classic
// script: it adds `SignaturesPage` to `window` and needs Icons, ScanView and
// ViewModel.

(function (root) {
    function start(env) {
        const { doc, invoke } = env;
        const el = id => doc.getElementById(id);
        const lead = el("sg-lead");
        const syncButton = el("sg-sync");
        const result = el("sg-result");
        let syncing = false;
        let scanning = false;

        function controls() {
            syncButton.disabled = syncing || scanning;
        }

        async function loadStatus() {
            try {
                const status = await invoke("signature_status_cmd");
                lead.textContent = root.ViewModel.signaturesLine(status, env.now());
            } catch (err) {
                env.log("could not read the signature status:", err);
                lead.textContent = "Signature status could not be loaded.";
            }
        }

        // The database is locked while a sync fetches, so a scan and a sync
        // never run together.
        async function sync() {
            if (syncing || scanning) return;
            syncing = true;
            controls();
            env.onSyncChange(true);
            root.Icons.message(doc, result, "Syncing\u2026", false);
            let model;
            try {
                model = root.ViewModel.syncModel(await invoke("sync_signatures_cmd"));
            } catch (err) {
                model = root.ViewModel.syncModel(undefined, String(err));
            }
            root.Icons.message(doc, result, model.text, model.failed);
            syncing = false;
            controls();
            env.onSyncChange(false);
            await loadStatus();
        }

        syncButton.addEventListener("click", sync);
        lead.textContent = "Loading signature status\u2026";

        return {
            ready: loadStatus(),
            setScanning(value) {
                scanning = value;
                controls();
            },
        };
    }

    root.SignaturesPage = { start };
})(window);
