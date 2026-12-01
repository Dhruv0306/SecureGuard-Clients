// Checks how the Scan screen is drawn (desktop/src/scan-screen.js) from its
// state, using the small fake document. The scripts are loaded the way the page
// loads them (scan-view.js, view-model.js, scan-state.js, scan-screen.js).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { createDocument } from "./fake-dom.js";

const context = {};
context.window = context;
for (const file of ["scan-view.js", "view-model.js", "scan-state.js", "scan-screen.js"]) {
    vm.runInNewContext(fs.readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8"), context);
}
const S = context.ScanState;
const Screen = context.ScanScreen;

const QUICK = [
    { path: "C:\\Users\\Meera\\Downloads", label: "Downloads" },
    { path: "C:\\Users\\Meera\\Desktop", label: "Desktop" },
    { path: "C:\\Users\\Meera\\Documents", label: "Documents" },
];
const FULL = [...QUICK, { path: "C:\\", label: "C:" }, { path: "D:\\", label: "D:" }];
const loaded = () => S.withPlaces(S.initial(), { quick: QUICK, full: FULL });

// The containers the page has (see index.html), made on the fake document.
function page() {
    const doc = createDocument();
    const make = (tag, id) => {
        const el = doc.createElement(tag);
        if (id) el.id = id;
        doc.body.append(el);
        return el;
    };
    const mode = make("div", "sc-mode");
    for (const m of ["quick", "full", "custom"]) {
        const b = doc.createElement("button");
        b.setAttribute("data-mode", m);
        mode.append(b);
    }
    const els = { mode, targets: make("div", "sc-targets"), go: make("button", "sc-go"), side: make("div", "sc-side") };
    return { doc, els };
}
const modeButtons = els => els.mode.querySelectorAll("[data-mode]");

// --- the toolbar ---

test("the mode switch marks the chosen mode as checked and gives only it a tab stop", () => {
    const { doc, els } = page();
    Screen.drawToolbar(doc, els, S.setMode(loaded(), "full"));
    const [quick, full, custom] = modeButtons(els);
    assert.deepEqual([quick, full, custom].map(b => b.getAttribute("aria-checked")), ["false", "true", "false"]);
    assert.deepEqual([quick, full, custom].map(b => b.getAttribute("tabindex")), ["-1", "0", "-1"]);
    assert.deepEqual([quick, full, custom].map(b => b.classList.contains("on")), [false, true, false]);
});

test("the mode switch is locked while a scan runs", () => {
    const { doc, els } = page();
    Screen.drawToolbar(doc, els, S.startScan(loaded()));
    assert.ok(modeButtons(els).every(b => b.disabled === true));
    assert.ok(els.mode.classList.contains("off"));
    Screen.drawToolbar(doc, els, loaded());
    assert.ok(modeButtons(els).every(b => b.disabled === false));
    assert.equal(els.mode.classList.contains("off"), false);
});

test("the targets field shows what the scan covers, as text, with the full text as its title", () => {
    const { doc, els } = page();
    Screen.drawToolbar(doc, els, loaded());
    assert.equal(els.targets.textContent, "Downloads, Desktop, Documents");
    assert.equal(els.targets.querySelector(".t").getAttribute("title"), "Downloads, Desktop, Documents");
    Screen.drawToolbar(doc, els, S.togglePlace(loaded(), QUICK[1].path));
    assert.equal(els.targets.textContent, "Downloads, Documents");
    Screen.drawToolbar(doc, els, S.setMode(loaded(), "full"));
    assert.equal(els.targets.textContent, "Downloads, Desktop, Documents, C:, D:");
    Screen.drawToolbar(doc, els, S.setMode(loaded(), "custom"));
    assert.equal(els.targets.textContent, "No folders chosen");
});

test("a folder name with markup in it is shown as text", () => {
    const { doc, els } = page();
    const s = S.addFolder(S.setMode(loaded(), "custom"), "C:\\data\\<b>bold&amp;\\z");
    Screen.drawToolbar(doc, els, s);
    assert.ok(els.targets.textContent.includes("<b>bold&amp;"));
    assert.equal(els.targets.querySelectorAll("b").length, 0);
});

test("after a single file was checked the field shows its path", () => {
    const { doc, els } = page();
    const s = S.showFile(loaded(), { file_name: "a.exe", verdict: "Clean", score: 3 }, "C:\\Users\\Meera\\Downloads\\a.exe");
    Screen.drawToolbar(doc, els, s);
    assert.equal(els.targets.textContent, "C:\\Users\\Meera\\Downloads\\a.exe");
});

test("the targets field has a folder icon that is hidden from screen readers", () => {
    const { doc, els } = page();
    Screen.drawToolbar(doc, els, loaded());
    const svg = els.targets.querySelector("svg");
    assert.ok(svg);
    assert.equal(svg.getAttribute("aria-hidden"), "true");
});

test("the Scan button says Scan with a play icon, and is off when nothing is selected", () => {
    const { doc, els } = page();
    Screen.drawToolbar(doc, els, loaded());
    assert.equal(els.go.textContent, "Scan");
    assert.equal(els.go.disabled, false);
    assert.equal(els.go.getAttribute("data-action"), "scan");
    assert.ok(els.go.classList.contains("go"));
    assert.ok(els.go.querySelector("svg"));
    Screen.drawToolbar(doc, els, S.setMode(loaded(), "custom"));
    assert.equal(els.go.disabled, true);
});

test("while a scan runs the button says Cancel and works, and after one click it says Cancelling and waits", () => {
    const { doc, els } = page();
    const running = S.startScan(loaded());
    Screen.drawToolbar(doc, els, running);
    assert.equal(els.go.textContent, "Cancel");
    assert.equal(els.go.disabled, false);
    assert.equal(els.go.getAttribute("data-action"), "cancel");
    assert.ok(els.go.classList.contains("cancel"));
    Screen.drawToolbar(doc, els, S.requestCancel(running));
    assert.equal(els.go.textContent, "Cancelling\u2026");
    assert.equal(els.go.disabled, true);
    Screen.drawToolbar(doc, els, loaded());
    assert.equal(els.go.classList.contains("cancel"), false);
    assert.equal(els.go.getAttribute("data-action"), "scan");
});

test("drawing again replaces what was drawn instead of adding to it", () => {
    const { doc, els } = page();
    for (let i = 0; i < 3; i += 1) Screen.drawToolbar(doc, els, loaded());
    assert.equal(els.targets.querySelectorAll("svg").length, 1);
    assert.equal(els.go.querySelectorAll("svg").length, 1);
});
