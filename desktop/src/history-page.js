// The History view: the newest saved results. Text is set with textContent
// only. A classic script: it adds `HistoryPage` to `window` and needs Icons,
// ScanView and ViewModel.

(function (root) {
    const SHAPE = { bad: "bad", sus: "warn", ok: "ok" };

    function start(env) {
        const { doc, invoke } = env;
        const note = doc.getElementById("hv-note");
        const list = doc.getElementById("hv-list");
        let latest = 0; // the newest request; an older answer is dropped
        let loaded = false;

        function text(tag, value, className) {
            const el = doc.createElement(tag);
            el.textContent = value;
            if (className) el.className = className;
            return el;
        }

        function row(scan) {
            const model = root.ViewModel.historyRowModel(scan);
            const item = doc.createElement("li");
            item.className = `hist ${model.kind}`;
            const main = doc.createElement("div");
            main.append(text("b", model.name, "name"), text("small", `SHA-256 ${model.hash}`, "reason"));
            item.append(root.Icons.icon(doc, SHAPE[model.kind], 20), main,
                text("span", model.word, "place"), text("span", String(model.score), "score"));
            return item;
        }

        // Never rejects: the Scan screen calls this after every scan.
        async function refresh() {
            const request = ++latest;
            try {
                const scans = await invoke("recent_scans_cmd", { limit: 20 });
                if (request !== latest) return;
                loaded = true;
                list.replaceChildren(...scans.map(row));
                note.textContent = scans.length === 0 ? "No saved results yet." : "";
            } catch (err) {
                env.log("failed to load history:", err);
                if (request === latest && !loaded) note.textContent = "History could not be loaded.";
            }
        }

        note.textContent = "Loading history\u2026";
        return { ready: refresh(), refresh };
    }

    root.HistoryPage = { start };
})(window);
