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
        warn: [["path", { d: "M12 4.5l8.5 15h-17z" }], ["path", { d: "M12 10v4.5M12 17.2v.1" }]],
        bad: [["path", { d: "M8.5 3.5h7l5 5v7l-5 5h-7l-5-5v-7z" }], ["path", { d: "M9 9l6 6M15 9l-6 6" }]],
        ok: [["circle", { cx: "12", cy: "12", r: "8.5" }], ["path", { d: "M8.5 12.3l2.5 2.5 4.7-5" }]],
        plus: [["path", { d: "M12 5v14M5 12h14" }]],
        x: [["path", { d: "M7 7l10 10M17 7L7 17" }]],
        file: [["path", { d: "M7 3.5h6.5L18 8v12.5H7z" }], ["path", { d: "M13.5 3.5V8H18" }]],
        drive: [["rect", { x: "3.5", y: "8", width: "17", height: "8", rx: "2" }], ["path", { d: "M7 12h.01M10 12h.01" }]],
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

    function checkbox(doc, attrs, checked, disabled) {
        const input = doc.createElement("input");
        input.setAttribute("type", "checkbox");
        for (const [key, value] of Object.entries(attrs)) input.setAttribute(key, value);
        input.checked = checked;
        input.disabled = disabled;
        return input;
    }

    function button(doc, className, attrs, disabled, ...content) {
        const el = doc.createElement("button");
        el.setAttribute("type", "button");
        el.className = className;
        for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
        el.disabled = disabled;
        el.append(...content);
        return el;
    }

    // Quick: the places with checkboxes. Full: the same and the drives, read only.
    function quickOrFull(doc, state, busy) {
        const full = state.mode === "full";
        const places = full ? state.places.full : state.places.quick;
        const parts = [text(doc, "h2", full ? "Full scan checks" : "Quick scan checks", "side-title")];
        if (places.length === 0) {
            parts.push(text(doc, "p", "No folders to check.", "hint"));
        }
        for (const place of places) {
            const row = doc.createElement(full ? "div" : "label");
            row.className = full ? "ro" : "pl";
            row.setAttribute("title", place.path);
            row.append(icon(doc, full && place.label.endsWith(":") ? "drive" : "folder", 18), text(doc, "span", place.label, "n"));
            if (!full) {
                row.append(checkbox(doc, { "data-path": place.path, class: "cb" }, state.checked.includes(place.path), busy));
            }
            parts.push(row);
        }
        if (full) {
            parts.push(text(doc, "p", "Read only. Use Custom to choose your own folders.", "hint"));
        }
        return parts;
    }

    // Custom: the chosen folders with a remove button, then add, subfolders and file.
    function custom(doc, state, busy) {
        const short = root.ViewModel.shortFolder;
        const parts = [text(doc, "h2", "Custom scan checks", "side-title")];
        if (state.folders.length === 0) {
            parts.push(text(doc, "p", "No folders yet.", "hint"));
        }
        for (const folder of state.folders) {
            const row = doc.createElement("div");
            row.className = "pl";
            row.setAttribute("title", folder);
            row.append(icon(doc, "folder", 18), text(doc, "span", short(folder), "n"),
                button(doc, "rm", { "data-remove": folder, "aria-label": `Remove ${short(folder)}` }, busy, icon(doc, "x", 16)));
            parts.push(row);
        }
        const option = doc.createElement("label");
        option.className = "opt";
        option.append(checkbox(doc, { "data-action": "recursive", class: "cb" }, state.recursive, busy), text(doc, "span", "Include subfolders"));
        parts.push(
            button(doc, "pl add", { "data-action": "add-folder" }, busy, icon(doc, "plus", 18), "Add a folder…"),
            option,
            button(doc, "lnk", { "data-action": "pick-file" }, busy, icon(doc, "file", 18), "Check one file…")
        );
        return parts;
    }

    // The block above the navigation: what a scan of the chosen kind covers.
    function drawSidebar(doc, els, state) {
        const busy = running(state);
        els.side.classList.toggle("locked", busy);
        els.side.replaceChildren(...(state.mode === "custom" ? custom(doc, state, busy) : quickOrFull(doc, state, busy)));
    }

    // The headline and the lines under it from the sentence for the phase the
    // screen is in, the stopped-early band, and the progress bar (shown only while
    // a scan runs; the sentence already says how far it is, so the bar is hidden
    // from screen readers).
    function drawSentence(doc, els, state, now) {
        const sentence = root.ViewModel.summarySentence(root.ScanState.summaryInput(state, now));
        els.headline.textContent = sentence.headline;
        els.lines.replaceChildren(...sentence.lines.map(line => text(doc, "p", line, "sub")));
        if (sentence.banner) {
            els.banner.replaceChildren(icon(doc, "warn", 20), text(doc, "span", sentence.banner));
        } else {
            els.banner.replaceChildren();
        }
        els.banner.classList.toggle("hidden", !sentence.banner);
        els.progress.setAttribute("aria-hidden", "true");
        els.progress.classList.toggle("hidden", !running(state));
    }

    const WORD = { bad: "Likely malicious", sus: "Worth a look" };

    // The filter chips: All, then each place that has findings. Hidden when
    // there is nothing found (a clean scan has none) and while a scan runs.
    function drawChips(doc, els, state) {
        const chips = root.ScanState.chips(state);
        const any = chips[0].count > 0 && !running(state);
        els.chips.classList.toggle("hidden", !any);
        els.chips.replaceChildren(...(any ? chips.map(chip => {
            const pressed = chip.key === state.filter;
            return button(doc, pressed ? "chip on" : "chip", { "data-chip": chip.key, "aria-pressed": pressed }, false,
                `${chip.label} ${root.ScanView.formatCount(chip.count)}`);
        }) : []));
    }

    // Every reason in plain words, the full path and the SHA-256.
    function details(doc, model) {
        const panel = doc.createElement("div");
        panel.className = "open";
        const why = doc.createElement("ul");
        why.append(...model.reasons.map(reason => text(doc, "li", reason)));
        panel.append(text(doc, "p", "Why", "k"), why, text(doc, "p", "Path", "k"), text(doc, "p", model.path, "v"),
            text(doc, "p", "SHA-256", "k"), text(doc, "p", model.sha256, "v num"));
        return panel;
    }

    function resultRow(doc, model) {
        const item = doc.createElement("li");
        item.className = model.open ? `row ${model.verdict} open-row` : `row ${model.verdict}`;
        const head = button(doc, "row-head", { "data-row": model.key, "aria-expanded": model.open }, false,
            icon(doc, model.verdict === "bad" ? "bad" : "warn", 20), text(doc, "span", WORD[model.verdict], "sr"));
        const main = doc.createElement("div");
        main.className = "main";
        main.append(text(doc, "b", model.name, "name"));
        if (model.firstReason) main.append(text(doc, "small", model.firstReason, "reason"));
        head.append(main);
        if (model.place) head.append(text(doc, "span", model.place, "place"));
        head.append(text(doc, "span", String(model.score), "score"));
        item.append(head);
        if (model.open) item.append(details(doc, model));
        return item;
    }

    // The result list: during a scan what has been found so far, afterwards the
    // filtered findings. A row opens in place to show its details.
    function drawList(doc, els, state) {
        const busy = running(state);
        els.list.setAttribute("aria-label", busy ? "Found so far" : "Results");
        const lead = busy ? [text(doc, "li", "Found so far", "lead")] : [];
        lead.forEach(item => item.setAttribute("aria-hidden", "true"));
        els.list.replaceChildren(...lead, ...root.ScanState.rows(state).map(model => resultRow(doc, model)));
    }

    function drawResults(doc, els, state) {
        drawChips(doc, els, state);
        drawList(doc, els, state);
    }

    const FILE_VERDICT = {
        Malicious: { kind: "bad", shape: "bad", word: "Likely malicious" },
        Suspicious: { kind: "sus", shape: "warn", word: "Worth a look" },
        Clean: { kind: "ok", shape: "ok", word: "Clean" },
    };

    // The result of checking one file: the verdict and score, why, the path and
    // the SHA-256. Empty in every other phase.
    function drawDetail(doc, els, state) {
        if (state.phase !== "file") {
            els.detail.replaceChildren();
            return;
        }
        const result = state.fileResult || {};
        const verdict = FILE_VERDICT[result.verdict] || { kind: "sus", shape: "warn", word: "Checked" };
        const reasons = (result.contributions || []).map(c => root.ScanView.reasonText(c.reason));
        const none = result.verdict === "Clean" ? "No signs of malware were found." : "No reasons were recorded.";
        const head = doc.createElement("div");
        head.className = `verd ${verdict.kind}`;
        head.append(icon(doc, verdict.shape, 24), text(doc, "b", verdict.word, "word"), text(doc, "span", String(result.score), "s"));
        const why = doc.createElement("ul");
        why.className = "why-l";
        why.append(...(reasons.length > 0 ? reasons : [none]).map(reason => text(doc, "li", reason)));
        const facts = doc.createElement("dl");
        facts.className = "det";
        facts.append(text(doc, "dt", "Path"), text(doc, "dd", state.filePath || result.file_name || "", "path"),
            text(doc, "dt", "SHA-256"), text(doc, "dd", result.sha256 || "", "sha num"));
        els.detail.replaceChildren(head, text(doc, "p", result.verdict === "Clean" ? "What was found" : "Why it was flagged", "why-title"),
            why, facts, button(doc, "lnk", { "data-action": "pick-file" }, false, "Check another file\u2026"));
    }

    root.ScanScreen = { drawToolbar, drawSidebar, drawSentence, drawResults, drawDetail, icon, text, button };
})(window);
