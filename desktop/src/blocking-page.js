// The Site blocking view: the helper status, Enable, and the blocked domains.
// Text is set with textContent only. A classic script: it adds `BlockingPage`
// to `window` and needs Icons and ScanView.

(function (root) {
    function start(env) {
        const { doc, invoke } = env;
        const el = id => doc.getElementById(id);
        const lead = el("bl-lead");
        const enableButton = el("bl-enable");
        const statusLine = el("bl-status");
        const blockButton = el("bl-block");
        let busy = false;

        const say = (text, failed) => root.Icons.message(doc, statusLine, text, failed);

        function controls() {
            enableButton.disabled = busy;
        }

        async function loadPanel() {
            let status = null;
            try {
                status = await invoke("helper_status_cmd");
            } catch (err) {
                env.log("could not read the helper status:", err);
            }
            const panel = root.ScanView.helperPanel(status);
            lead.textContent = panel.text;
            enableButton.hidden = !panel.showEnable;
            blockButton.className = panel.showEnable ? "btn2" : "";
        }

        async function enable() {
            if (busy) return;
            busy = true;
            controls();
            say("Waiting for your approval\u2026");
            try {
                await invoke("enable_blocking_cmd");
                say("");
                await loadPanel();
            } catch (err) {
                // The text says whether it was declined, refused or timed out.
                say(String(err), true);
            }
            busy = false;
            controls();
        }

        enableButton.addEventListener("click", enable);
        enableButton.hidden = true;
        lead.textContent = "Checking site blocking\u2026";

        return { ready: loadPanel() };
    }

    root.BlockingPage = { start };
})(window);
