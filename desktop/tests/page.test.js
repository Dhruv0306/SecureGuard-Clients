// Checks the page against the script that drives it, as plain text: no DOM
// library, no browser. It keeps a move of markup from breaking main.js
// (an element it reads by id going missing makes the whole script throw).
// Run with `node --test "desktop/tests/**/*.test.js"`.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const read = name => fs.readFileSync(new URL(`../src/${name}`, import.meta.url), "utf8");
const page = read("index.html");
const main = read("main.js");

const idsIn = html => [...html.matchAll(/\sid="([^"]+)"/g)].map(m => m[1]);

test("every element main.js looks up by id is in the page exactly once", () => {
    const wanted = [...main.matchAll(/getElementById\("([^"]+)"\)/g)].map(m => m[1]);
    assert.ok(wanted.length > 30, "main.js looks up few ids: has the lookup style changed?");
    const present = idsIn(page);
    for (const id of new Set(wanted)) {
        const times = present.filter(p => p === id).length;
        assert.equal(times, 1, `#${id} appears ${times} times in index.html`);
    }
});

test("no id is used twice in the page", () => {
    const present = idsIn(page);
    const repeated = present.filter((id, i) => present.indexOf(id) !== i);
    assert.deepEqual(repeated, []);
});

test("scan-view.js is loaded before main.js, which reads window.ScanView", () => {
    const scripts = [...page.matchAll(/<script\s+src="([^"]+)"/g)].map(m => m[1]);
    assert.ok(scripts.includes("scan-view.js") && scripts.includes("main.js"));
    assert.ok(scripts.indexOf("scan-view.js") < scripts.indexOf("main.js"));
});
