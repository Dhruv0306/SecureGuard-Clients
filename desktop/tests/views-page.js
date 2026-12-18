// A fake page with just the elements a view script looks up, and a loader for
// the page's scripts. Not a test file.

import fs from "node:fs";
import vm from "node:vm";
import { createDocument } from "./fake-dom.js";

export function load(...files) {
    const context = {};
    context.window = context;
    for (const file of files) {
        vm.runInNewContext(fs.readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8"), context);
    }
    return context;
}

// `elements` maps an id to its tag.
export function viewPage(elements) {
    const doc = createDocument();
    const els = {};
    for (const [id, tag] of Object.entries(elements)) {
        const el = doc.createElement(tag);
        el.id = id;
        doc.body.append(el);
        els[id] = el;
    }
    return { doc, els };
}

// A promise the test settles when it chooses.
export function deferred() {
    let resolve, reject;
    const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
    return { promise, resolve, reject };
}
