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
        const domainInput = el("bl-domain");
        const count = el("bl-count");
        const list = el("bl-list");

        // Each call sends the helper the whole list, so they run one at a time
        // or an older list could arrive last.
        const queue = [];
        const pending = new Set(); // domains waiting to be unblocked
        let busy = false;
        let failed = false; // something in this run failed: keep its message
        let domains = [];
        let loaded = false;

        const say = (text, failed) => root.Icons.message(doc, statusLine, text, failed);

        function controls() {
            enableButton.disabled = busy;
            blockButton.disabled = busy;
        }

        function rowButtons() {
            return Array.from(list.querySelectorAll("[data-unblock]"));
        }

        const shown = new Map(); // domain -> { item, button }

        function makeRow(domain) {
            const item = doc.createElement("li");
            item.className = "domain";
            const name = doc.createElement("span");
            name.textContent = domain;
            name.className = "dname";
            const button = doc.createElement("button");
            button.setAttribute("type", "button");
            button.setAttribute("data-unblock", domain);
            button.setAttribute("aria-label", `Unblock ${domain}`);
            button.className = "lk";
            button.textContent = "Unblock";
            button.addEventListener("click", () => unblock(domain));
            item.append(name, button);
            return { item, button };
        }

        // Only the rows that were added or removed change. Replacing a row
        // under the mouse would lose a click that had already started on it.
        function drawList() {
            const active = doc.activeElement;
            const held = active && active.getAttribute ? active.getAttribute("data-unblock") : null;
            for (const [domain, row] of shown) {
                if (!domains.includes(domain)) {
                    row.item.remove();
                    shown.delete(domain);
                }
            }
            for (const domain of domains) {
                if (!shown.has(domain)) shown.set(domain, makeRow(domain));
                shown.get(domain).button.disabled = pending.has(domain);
            }
            const wanted = domains.map(domain => shown.get(domain).item);
            for (const item of wanted) {
                if (item.parentNode !== list) list.append(item);
            }
            const children = Array.from(list.children);
            if (children.some((item, i) => item !== wanted[i])) list.replaceChildren(...wanted);
            count.textContent = domains.length > 0 ? `Blocked domains, ${domains.length}` : "";
            count.hidden = domains.length === 0;
            if (held !== null && !shown.has(held)) domainInput.focus();
        }

        async function loadList() {
            try {
                domains = await invoke("list_blocked_domains_cmd");
                loaded = true;
                drawList();
            } catch (err) {
                env.log("failed to load blocked domains:", err);
                if (loaded) {
                    drawList(); // keep the old rows, with their buttons up to date
                } else {
                    count.textContent = "The blocked list could not be loaded.";
                    count.hidden = false;
                }
            }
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

        async function drain() {
            if (busy) return;
            busy = true;
            failed = false;
            controls();
            while (queue.length > 0) {
                await queue.shift()();
            }
            busy = false;
            controls();
        }

        function progress(text) {
            if (!failed) say(text);
        }

        function fail(text) {
            if (!failed) say(text, true);
            failed = true;
        }

        function enable() {
            if (busy) return;
            queue.push(async () => {
                say("Waiting for your approval\u2026");
                try {
                    await invoke("enable_blocking_cmd");
                    progress("");
                    await loadPanel();
                } catch (err) {
                    // The text says whether it was declined, refused or timed out.
                    fail(String(err));
                }
            });
            drain();
        }

        function block() {
            const domain = domainInput.value.trim();
            if (busy || !domain) return;
            queue.push(async () => {
                say(`Blocking ${domain}\u2026`);
                try {
                    await invoke("block_domain_cmd", { domain, reason: null });
                    say(`Blocked ${domain}`);
                    domainInput.value = "";
                    await loadList();
                } catch (err) {
                    fail(root.ScanView.domainFailureText("block", domain, err));
                    await loadPanel();
                }
            });
            drain();
        }

        // Always accepted, even while something else runs: it waits its turn.
        function unblock(domain) {
            if (pending.has(domain)) return;
            pending.add(domain);
            const buttons = rowButtons();
            const at = buttons.findIndex(b => b.getAttribute("data-unblock") === domain);
            const free = b => !pending.has(b.getAttribute("data-unblock"));
            const next = buttons.slice(at + 1).find(free) || buttons.slice(0, at).reverse().find(free);
            if (buttons[at]) buttons[at].disabled = true;
            (next || domainInput).focus();
            queue.push(async () => {
                progress(`Unblocking ${domain}\u2026`);
                try {
                    await invoke("unblock_domain_cmd", { domain });
                    pending.delete(domain);
                    progress(`Unblocked ${domain}`);
                    await loadList();
                } catch (err) {
                    pending.delete(domain);
                    fail(root.ScanView.domainFailureText("unblock", domain, err));
                    // With no helper the rest would only fail and roll back.
                    if (String(err).startsWith("helper-unreachable:")) {
                        queue.length = 0;
                        pending.clear();
                    }
                    await loadList();
                    await loadPanel();
                }
            });
            drain();
        }

        enableButton.addEventListener("click", enable);
        blockButton.addEventListener("click", block);
        domainInput.addEventListener("keydown", event => {
            if (event.key === "Enter") block();
        });
        enableButton.hidden = true;
        lead.textContent = "Checking site blocking\u2026";

        return { ready: Promise.all([loadPanel(), loadList()]) };
    }

    root.BlockingPage = { start };
})(window);
