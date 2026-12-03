// Joins the Scan screen's state (scan-state.js), its drawing (scan-screen.js) and
// the commands. It takes everything it touches in an `env` object (the document,
// invoke, listen, the dialogs), so desktop/tests/scan-controller.test.js can run
// the whole screen in Node. A classic script: it adds `ScanController` to `window`.

(function (root) {
    const IDS = {
        mode: "sc-mode", targets: "sc-targets", go: "sc-go", side: "sc-side", headline: "sc-headline", lines: "sc-lines",
        banner: "sc-banner", progress: "sc-progress", chips: "sc-chips", list: "sc-list", detail: "sc-detail",
    };
    // The attributes that tell the controls apart; used to put focus back after a redraw.
    const KEYED = ["data-path", "data-chip", "data-row", "data-remove", "data-action", "data-mode"];
    const STEP = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };

    function start(env) {
        const { doc, invoke } = env;
        const S = root.ScanState;
        const Screen = root.ScanScreen;
        const els = {};
        for (const [name, id] of Object.entries(IDS)) els[name] = doc.getElementById(id);
        let ui = S.initial();

        const all = selector => Array.from(doc.querySelectorAll(selector));

        // Drawing replaces the controls, so note which one has focus and put it back.
        function focusKey() {
            const active = doc.activeElement;
            if (!active || !active.hasAttribute) return null;
            const attr = KEYED.find(name => active.hasAttribute(name));
            return attr ? [attr, active.getAttribute(attr)] : null;
        }

        function restoreFocus(key) {
            if (!key) return;
            const target = all(`[${key[0]}]`).find(el => el.getAttribute(key[0]) === key[1]);
            if (target) target.focus();
        }

        // The controls that drawing creates anew each time get their listeners here.
        function wire() {
            for (const box of Array.from(els.side.querySelectorAll("[data-path]"))) {
                box.addEventListener("change", () => {
                    ui = S.togglePlace(ui, box.getAttribute("data-path"));
                    render();
                });
            }
        }

        function render() {
            const key = focusKey();
            Screen.drawToolbar(doc, els, ui);
            Screen.drawSidebar(doc, els, ui);
            Screen.drawSentence(doc, els, ui, env.now());
            Screen.drawResults(doc, els, ui);
            Screen.drawDetail(doc, els, ui);
            wire();
            restoreFocus(key);
        }

        // The mode switch is a radio group: click chooses, the arrow keys move and wrap.
        const modes = Array.from(els.mode.querySelectorAll("[data-mode]"));
        function choose(mode) {
            ui = S.setMode(ui, mode);
            render();
            const chosen = modes.find(button => button.getAttribute("data-mode") === ui.mode);
            if (chosen) chosen.focus();
        }
        for (const button of modes) {
            button.addEventListener("click", () => choose(button.getAttribute("data-mode")));
            button.addEventListener("keydown", event => {
                if (!(event.key in STEP)) return;
                if (event.preventDefault) event.preventDefault();
                const at = modes.indexOf(button);
                choose(modes[(at + STEP[event.key] + modes.length) % modes.length].getAttribute("data-mode"));
            });
        }

        render();
        const ready = Promise.all([
            invoke("scan_places_cmd").then(places => { ui = S.withPlaces(ui, places); }).catch(() => {}),
            invoke("signature_status_cmd").then(status => { ui = S.withStatus(ui, status); }).catch(() => {}),
        ]).then(() => render());

        return {
            ready,
            isScanning: () => ui.phase === "scanning",
            setBusy(busy) {
                ui = S.setBusy(ui, busy);
                render();
            },
        };
    }

    root.ScanController = { start };
})(window);
