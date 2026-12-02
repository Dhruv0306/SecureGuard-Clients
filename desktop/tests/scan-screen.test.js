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

// --- the sidebar ---

const rows = el => el.querySelectorAll(".pl");
const names = el => el.querySelectorAll(".n").map(n => n.textContent);

test("Quick lists every place with a checkbox that follows the ticks", () => {
    const { doc, els } = page();
    Screen.drawSidebar(doc, els, S.togglePlace(loaded(), QUICK[1].path));
    assert.equal(els.side.querySelector(".side-title").textContent, "Quick scan checks");
    assert.deepEqual(names(els.side), ["Downloads", "Desktop", "Documents"]);
    const boxes = els.side.querySelectorAll('[type="checkbox"]');
    assert.deepEqual(boxes.map(b => b.getAttribute("data-path")), QUICK.map(p => p.path));
    assert.deepEqual(boxes.map(b => b.checked), [true, false, true]);
    assert.ok(boxes.every(b => b.disabled === false));
    assert.equal(rows(els.side)[0].getAttribute("title"), QUICK[0].path);
});

test("Quick shows no Add a folder or subfolder controls, since Quick always looks inside", () => {
    const { doc, els } = page();
    Screen.drawSidebar(doc, els, loaded());
    assert.equal(els.side.querySelectorAll("[data-action]").length, 0);
    assert.equal(els.side.textContent.includes("Include subfolders"), false);
});

test("Full lists everything it covers, read only, with a drive icon for drives", () => {
    const { doc, els } = page();
    Screen.drawSidebar(doc, els, S.setMode(loaded(), "full"));
    assert.equal(els.side.querySelector(".side-title").textContent, "Full scan checks");
    assert.deepEqual(names(els.side), ["Downloads", "Desktop", "Documents", "C:", "D:"]);
    assert.equal(els.side.querySelectorAll("input").length, 0);
    assert.equal(els.side.querySelectorAll("button").length, 0);
    assert.match(els.side.querySelector(".hint").textContent, /Read only\. Use Custom to choose your own folders\./);
    const drive = els.side.querySelectorAll(".ro")[3].querySelector("svg");
    const folder = els.side.querySelectorAll(".ro")[0].querySelector("svg");
    assert.notEqual(drive.children[0].tagName + drive.children.length, folder.children[0].tagName + folder.children.length);
});

test("Custom with no folders says so and still offers to add one and to check a file", () => {
    const { doc, els } = page();
    Screen.drawSidebar(doc, els, S.setMode(loaded(), "custom"));
    assert.equal(els.side.querySelector(".side-title").textContent, "Custom scan checks");
    assert.equal(els.side.querySelector(".hint").textContent, "No folders yet.");
    const actions = els.side.querySelectorAll("[data-action]").map(e => e.getAttribute("data-action"));
    assert.deepEqual(actions, ["add-folder", "recursive", "pick-file"]);
    assert.equal(els.side.querySelector('[data-action="add-folder"]').textContent, "Add a folder\u2026");
    assert.equal(els.side.querySelector('[data-action="pick-file"]').textContent, "Check one file\u2026");
});

test("Custom lists the folders short, each with a remove button that names its folder", () => {
    const { doc, els } = page();
    let s = S.setMode(loaded(), "custom");
    s = S.addFolder(S.addFolder(s, "C:\\Users\\Meera\\Pictures"), "D:\\Work");
    Screen.drawSidebar(doc, els, s);
    assert.deepEqual(names(els.side), ["\u2026\\Meera\\Pictures", "D:\\Work"]);
    assert.equal(els.side.querySelector(".hint"), null);
    const remove = els.side.querySelectorAll("[data-remove]");
    assert.deepEqual(remove.map(b => b.getAttribute("data-remove")), ["C:\\Users\\Meera\\Pictures", "D:\\Work"]);
    assert.deepEqual(remove.map(b => b.getAttribute("aria-label")), ["Remove \u2026\\Meera\\Pictures", "Remove D:\\Work"]);
    assert.equal(rows(els.side)[0].getAttribute("title"), "C:\\Users\\Meera\\Pictures");
});

test("the subfolder box follows the flag", () => {
    const { doc, els } = page();
    const custom = S.setMode(loaded(), "custom");
    Screen.drawSidebar(doc, els, custom);
    assert.equal(els.side.querySelector('[data-action="recursive"]').checked, true);
    Screen.drawSidebar(doc, els, S.setRecursive(custom, false));
    assert.equal(els.side.querySelector('[data-action="recursive"]').checked, false);
});

test("while a scan runs every control in the sidebar is off", () => {
    const { doc, els } = page();
    Screen.drawSidebar(doc, els, S.startScan(loaded()));
    assert.ok(els.side.classList.contains("locked"));
    assert.ok(els.side.querySelectorAll("input").every(i => i.disabled === true));
    let s = S.addFolder(S.setMode(loaded(), "custom"), "D:\\Work");
    Screen.drawSidebar(doc, els, S.startScan(s));
    assert.ok(els.side.querySelectorAll("button").every(b => b.disabled === true));
    assert.ok(els.side.querySelectorAll("input").every(i => i.disabled === true));
    Screen.drawSidebar(doc, els, loaded());
    assert.equal(els.side.classList.contains("locked"), false);
});

test("a place or folder name with markup in it is shown as text, and drawing again replaces the block", () => {
    const { doc, els } = page();
    const places = { quick: [{ path: "C:\\x\\<i>y</i>", label: "<i>y</i> & co" }], full: [] };
    Screen.drawSidebar(doc, els, S.withPlaces(S.initial(), places));
    Screen.drawSidebar(doc, els, S.withPlaces(S.initial(), places));
    assert.deepEqual(names(els.side), ["<i>y</i> & co"]);
    assert.equal(els.side.querySelectorAll("i").length, 0);
    assert.equal(els.side.querySelectorAll(".side-title").length, 1);
});
