// The outline icons every view draws, on a 24 by 24 grid. A classic script: it
// adds `Icons` to `window`.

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
        refresh: [["path", { d: "M20 11a8 8 0 1 0-2.3 5.7" }], ["path", { d: "M20 5v6h-6" }]],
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

    // A status line: plain text, or the error style with its icon.
    function message(doc, el, value, failed) {
        const text = doc.createElement("span");
        text.textContent = value;
        el.className = failed ? "msg err" : "msg";
        el.replaceChildren(...(failed ? [icon(doc, "bad", 17), text] : [text]));
    }

    root.Icons = { icon, message };
})(window);
