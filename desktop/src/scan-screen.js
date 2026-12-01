// Draws the Scan screen from its state (scan-state.js): the toolbar controls,
// the sidebar block, the sentence and the results. Every piece of text, from the
// engine or the file system or fixed, is set with textContent and never as
// markup, so a file name with HTML in it is shown as text. A classic script: it
// adds `ScanScreen` to `window` and needs ScanView, ViewModel and ScanState.

(function (root) {
    const SVG_NS = "http://www.w3.org/2000/svg";

    // Icon shapes: [tag, attributes] pairs on a 24 by 24 grid, drawn as outlines.
    const SHAPES = {
        folder: [["path", { d: "M3.5 7.5h6l2 2.5h9v9h-17z" }]],
        play: [["path", { d: "M8 5.5v13l10-6.5z" }]],
        stop: [["rect", { x: "7", y: "7", width: "10", height: "10", rx: "1.5" }]],
    };

    function icon(doc, name, size) {
        const svg = doc.createElementNS(SVG_NS, "svg");
        const attrs = {
            width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor",
            "stroke-width": "1.7", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true",
        };
        for (const [key, value] of Object.entries(attrs)) svg.setAttribute(key, value);
        for (const [tag, shape] of SHAPES[name] || []) {
            const part = doc.createElementNS(SVG_NS, tag);
            for (const [key, value] of Object.entries(shape)) part.setAttribute(key, value);
            svg.append(part);
        }
        return svg;
    }

    function text(doc, tag, value, className) {
        const el = doc.createElement(tag);
        el.textContent = value;
        if (className) el.className = className;
        return el;
    }

    const running = state => state.phase === "scanning";

    // The Quick, Full and Custom switch, the targets field and the Scan button.
    function drawToolbar(doc, els, state) {
        const S = root.ScanState;
        els.mode.classList.toggle("off", running(state));
        for (const button of els.mode.querySelectorAll("[data-mode]")) {
            const chosen = button.getAttribute("data-mode") === state.mode;
            button.setAttribute("aria-checked", chosen);
            button.setAttribute("tabindex", chosen ? "0" : "-1");
            button.classList.toggle("on", chosen);
            button.disabled = running(state);
        }

        const list = state.mode === "full" ? state.places.full : state.places.quick;
        const shown = state.phase === "file" && state.filePath
            ? state.filePath
            : root.ViewModel.targetsText(state.mode, list, state.checked, state.folders);
        const field = text(doc, "span", shown, "t");
        field.setAttribute("title", shown);
        els.targets.replaceChildren(icon(doc, "folder", 17), field);

        if (running(state)) {
            els.go.className = "go cancel";
            els.go.setAttribute("data-action", "cancel");
            els.go.disabled = state.cancelling;
            els.go.replaceChildren(icon(doc, "stop", 14), state.cancelling ? "Cancelling\u2026" : "Cancel");
        } else {
            els.go.className = "go";
            els.go.setAttribute("data-action", "scan");
            els.go.disabled = !S.canScan(state);
            els.go.replaceChildren(icon(doc, "play", 14), "Scan");
        }
    }

    root.ScanScreen = { drawToolbar, icon, text };
})(window);
