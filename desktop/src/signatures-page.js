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
        const keyInput = el("sg-key");
        const saveButton = el("sg-save");
        const removeButton = el("sg-remove");
        const keyLine = el("sg-key-status");
        let keyBusy = false;
        let syncing = false;
        let scanning = false;

        function controls() {
            syncButton.disabled = syncing || scanning || keyBusy;
            for (const control of [keyInput, saveButton, removeButton]) {
                control.disabled = syncing || keyBusy;
            }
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
            if (syncing || scanning || keyBusy) return;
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

        function showKey(status) {
            keyLine.textContent = root.ScanView.keyStatusText(status);
            removeButton.hidden = !(status && status.saved);
        }

        async function loadKey() {
            try {
                showKey(await invoke("auth_key_status_cmd"));
            } catch (err) {
                keyLine.textContent = `Key status unavailable: ${err}`;
            }
        }

        // Save and Remove: one at a time, never during a sync.
        async function changeKey(command, args, failure) {
            keyBusy = true;
            controls();
            try {
                showKey(await invoke(command, args));
                result.replaceChildren();
                result.className = "msg";
            } catch (err) {
                keyLine.textContent = `${failure}: ${err}`;
            } finally {
                keyBusy = false;
                controls();
            }
        }

        function save() {
            if (syncing || keyBusy) return;
            // The text leaves the page at once: it is sent once and not kept.
            const key = keyInput.value;
            keyInput.value = "";
            changeKey("save_auth_key_cmd", { key }, "Could not save the key");
        }

        saveButton.addEventListener("click", save);
        keyInput.addEventListener("keydown", event => {
            if (event.key === "Enter") save();
        });
        removeButton.addEventListener("click", () => {
            if (syncing || keyBusy) return;
            changeKey("clear_auth_key_cmd", undefined, "Could not remove the key");
        });
        removeButton.hidden = true;
        const syncLabel = doc.createElement("span");
        syncLabel.textContent = "Sync signatures";
        syncButton.replaceChildren(root.Icons.icon(doc, "refresh", 16), syncLabel);
        syncButton.addEventListener("click", sync);
        lead.textContent = "Loading signature status\u2026";

        return {
            ready: Promise.all([loadStatus(), loadKey()]),
            setScanning(value) {
                scanning = value;
                controls();
            },
        };
    }

    root.SignaturesPage = { start };
})(window);
