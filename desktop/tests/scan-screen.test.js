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
for (const file of ["icons.js", "scan-view.js", "view-model.js", "scan-state.js", "scan-screen.js"]) {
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
    const els = {
        mode, targets: make("div", "sc-targets"), go: make("button", "sc-go"), side: make("div", "sc-side"),
        headline: make("h1", "sc-headline"), lines: make("div", "sc-lines"), banner: make("div", "sc-banner"),
        progress: make("div", "sc-progress"), chips: make("div", "sc-chips"), list: make("ul", "sc-list"), detail: make("div", "sc-detail"),
    };
    els.banner.className = "hidden";
    els.progress.className = "hidden";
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

// --- the sentence, the band and the progress bar ---

const NOW = new Date(2026, 10, 28);
const WHEN = new Date(2026, 10, 11, 18, 2).getTime() / 1000;
const finding = (path, verdict, score, name = path.split("\\").pop()) => ({
    path, result: { file_name: name, sha256: "ab", verdict, score, contributions: [{ reason: "HIGH_ENTROPY_EXECUTABLE", points: 30 }] },
});
const report = (findings, over = {}) => ({
    findings, scanned: 14209, clean: 14209 - findings.length, suspicious: findings.filter(f => f.result.verdict === "Suspicious").length,
    malicious: findings.filter(f => f.result.verdict === "Malicious").length, elapsed_ms: 38250, stop_reason: "completed",
    skipped_excluded: 200, skipped_too_large: 5, skipped_links_or_special: 3, unreadable_files: 2, unreadable_dirs: 1, ...over,
});
const ready = () => S.withStatus(loaded(), { total: 48731, last_checked_at: WHEN });
const lineTexts = els => els.lines.children.map(c => c.textContent);

test("idle: the headline and one line say what a scan checks and when signatures were checked", () => {
    const { doc, els } = page();
    Screen.drawSentence(doc, els, ready(), NOW);
    assert.equal(els.headline.textContent, "Ready to scan.");
    assert.deepEqual(lineTexts(els), ["Quick scan checks 3 folders. Signatures last checked 11 Nov, 18:02."]);
    assert.ok(els.banner.classList.contains("hidden"));
    assert.ok(els.progress.classList.contains("hidden"));
});

test("each line is its own paragraph, and drawing again replaces them", () => {
    const { doc, els } = page();
    const done = S.finish(S.startScan(ready()), report([finding("C:\\Users\\Meera\\Downloads\\a.exe", "Malicious", 92), finding("C:\\Users\\Meera\\Desktop\\b.zip", "Suspicious", 41)]));
    Screen.drawSentence(doc, els, done, NOW);
    Screen.drawSentence(doc, els, done, NOW);
    assert.equal(els.headline.textContent, "One file needs your attention.");
    assert.deepEqual(lineTexts(els), [
        "1 likely malicious, 1 worth a look.",
        "Quick scan finished in 38.2 s. 14,209 files checked, 211 skipped. Nothing was changed or deleted.",
    ]);
    assert.ok(els.lines.children.every(c => c.tagName === "p"));
});

test("scanning: the progress bar shows and the line names the folder being read", () => {
    const { doc, els } = page();
    const s = S.progress(S.startScan(ready()), { scanned: 4210, findings: 2, current_dir: "C:\\Users\\Meera\\Downloads", new_findings: [] });
    Screen.drawSentence(doc, els, s, NOW);
    assert.equal(els.headline.textContent, "Checking your files.");
    assert.deepEqual(lineTexts(els), ["Scanned 4,210 files, 2 flagged in \u2026\\Downloads"]);
    assert.equal(els.progress.classList.contains("hidden"), false);
    assert.equal(els.progress.getAttribute("aria-hidden"), "true");
    Screen.drawSentence(doc, els, S.finish(s, report([])), NOW);
    assert.ok(els.progress.classList.contains("hidden"));
});

test("stopped early: the headline starts So far and the band gives the reason with the files checked", () => {
    const { doc, els } = page();
    const stopped = S.finish(S.startScan(ready()), report([finding("C:\\Users\\Meera\\Downloads\\a.exe", "Malicious", 92)], { stop_reason: "cancelled", scanned: 8317 }));
    Screen.drawSentence(doc, els, stopped, NOW);
    assert.equal(els.headline.textContent, "So far, one file needs your attention.");
    assert.equal(els.banner.classList.contains("hidden"), false);
    assert.equal(els.banner.textContent, "Scan cancelled. Showing what was found so far. 8,317 files checked.");
    assert.ok(els.banner.querySelector("svg"));
    Screen.drawSentence(doc, els, ready(), NOW);
    assert.ok(els.banner.classList.contains("hidden"));
    assert.equal(els.banner.textContent, "");
});

test("a clean scan, one file, and a failure each get their sentence", () => {
    const { doc, els } = page();
    Screen.drawSentence(doc, els, S.finish(S.startScan(ready()), report([], { elapsed_ms: 41000 })), NOW);
    assert.equal(els.headline.textContent, "Nothing looks wrong.");
    assert.deepEqual(lineTexts(els), ["Quick scan finished in 41.0 s. 14,209 files checked, 211 skipped."]);
    Screen.drawSentence(doc, els, S.showFile(ready(), { file_name: "invoice.pdf.exe", verdict: "Malicious", score: 92 }, "C:\\x\\invoice.pdf.exe"), NOW);
    assert.equal(els.headline.textContent, "This file is likely malicious.");
    assert.deepEqual(lineTexts(els), ["invoice.pdf.exe. Score 92."]);
    Screen.drawSentence(doc, els, S.fail(ready(), "A scan is already running."), NOW);
    assert.equal(els.headline.textContent, "The scan could not start.");
    assert.deepEqual(lineTexts(els), ["A scan is already running."]);
});

test("a file name or error text with markup in it is shown as text", () => {
    const { doc, els } = page();
    Screen.drawSentence(doc, els, S.showFile(ready(), { file_name: "<b>x</b>.exe", verdict: "Clean", score: 1 }, ""), NOW);
    assert.equal(els.lines.textContent, "<b>x</b>.exe. Score 1.");
    assert.equal(els.lines.querySelectorAll("b").length, 0);
    Screen.drawSentence(doc, els, S.fail(ready(), "<script>alert(1)</script>"), NOW);
    assert.equal(els.lines.textContent, "<script>alert(1)</script>");
    assert.equal(els.lines.querySelectorAll("script").length, 0);
});

// --- the chips and the result rows ---

const DOWN = "C:\\Users\\Meera\\Downloads\\";
const found = [
    finding(DOWN + "a.exe", "Malicious", 92),
    finding("C:\\Users\\Meera\\Desktop\\b.zip", "Suspicious", 41),
    finding(DOWN + "c.dll", "Suspicious", 50),
];
const withResults = () => S.finish(S.startScan(ready()), report(found));
const chipTexts = els => els.chips.querySelectorAll("[data-chip]").map(c => c.textContent);
const rowItems = els => els.list.querySelectorAll(".row");

test("no chips and no rows before there is a result", () => {
    const { doc, els } = page();
    Screen.drawResults(doc, els, ready());
    assert.ok(els.chips.classList.contains("hidden"));
    assert.equal(els.chips.children.length, 0);
    assert.equal(els.list.children.length, 0);
    Screen.drawResults(doc, els, S.finish(S.startScan(ready()), report([])));
    assert.ok(els.chips.classList.contains("hidden"), "a clean scan has no chips");
});

test("chips: All first, then the places that have findings, biggest first, with their counts", () => {
    const { doc, els } = page();
    Screen.drawResults(doc, els, withResults());
    assert.equal(els.chips.classList.contains("hidden"), false);
    assert.deepEqual(chipTexts(els), ["All 3", "Downloads 2", "Desktop 1"]);
    const chips = els.chips.querySelectorAll("[data-chip]");
    assert.deepEqual(chips.map(c => c.getAttribute("data-chip")), ["all", QUICK[0].path, QUICK[1].path]);
    assert.ok(chips.every(c => c.tagName === "button" && c.getAttribute("type") === "button"));
});

test("the chip of the current filter is the pressed one", () => {
    const { doc, els } = page();
    Screen.drawResults(doc, els, withResults());
    const pressed = () => els.chips.querySelectorAll("[data-chip]").filter(c => c.getAttribute("aria-pressed") === "true").map(c => c.textContent);
    assert.deepEqual(pressed(), ["All 3"]);
    Screen.drawResults(doc, els, S.setFilter(withResults(), QUICK[1].path));
    assert.deepEqual(pressed(), ["Desktop 1"]);
    assert.ok(els.chips.querySelector(".on").textContent === "Desktop 1");
});

test("rows: malicious first then suspicious by score, each with name, reason, place and score", () => {
    const { doc, els } = page();
    Screen.drawResults(doc, els, withResults());
    assert.deepEqual(rowItems(els).map(r => r.querySelector(".name").textContent), ["a.exe", "c.dll", "b.zip"]);
    const first = rowItems(els)[0];
    assert.equal(first.querySelector(".reason").textContent, "Executable looks packed or encrypted");
    assert.equal(first.querySelector(".place").textContent, "Downloads");
    assert.equal(first.querySelector(".score").textContent, "92");
});

test("a verdict is shown by shape, colour class and a word for screen readers, never by colour alone", () => {
    const { doc, els } = page();
    Screen.drawResults(doc, els, withResults());
    const [bad, sus] = rowItems(els);
    assert.ok(bad.classList.contains("bad") && sus.classList.contains("sus"));
    assert.equal(bad.querySelector(".sr").textContent, "Likely malicious");
    assert.equal(sus.querySelector(".sr").textContent, "Worth a look");
    const shape = row => row.querySelector("svg").children.map(c => c.getAttribute("d")).join("|");
    assert.notEqual(shape(bad), shape(sus));
    assert.equal(bad.querySelector("svg").getAttribute("aria-hidden"), "true");
});

test("a row is closed until opened: its head says so, and the open row shows every reason, the path and the SHA-256", () => {
    const { doc, els } = page();
    Screen.drawResults(doc, els, withResults());
    const head = row => row.querySelector(".row-head");
    assert.ok(rowItems(els).every(r => head(r).getAttribute("aria-expanded") === "false"));
    assert.equal(els.list.querySelectorAll(".open").length, 0);
    assert.equal(head(rowItems(els)[0]).getAttribute("data-row"), DOWN + "a.exe");
    Screen.drawResults(doc, els, S.toggleRow(withResults(), DOWN + "a.exe"));
    const open = rowItems(els)[0];
    assert.equal(head(open).getAttribute("aria-expanded"), "true");
    assert.deepEqual(open.querySelector(".open").querySelectorAll("li").map(li => li.textContent), ["Executable looks packed or encrypted"]);
    assert.match(open.querySelector(".open").textContent, /Why/);
    assert.match(open.querySelector(".open").textContent, /C:\\Users\\Meera\\Downloads\\a\.exe/);
    assert.match(open.querySelector(".open").textContent, /SHA-256ab/);
    assert.equal(rowItems(els).filter(r => r.querySelector(".open")).length, 1);
});

test("the filter shows only the findings of the chosen place", () => {
    const { doc, els } = page();
    Screen.drawResults(doc, els, S.setFilter(withResults(), QUICK[0].path));
    assert.deepEqual(rowItems(els).map(r => r.querySelector(".name").textContent), ["a.exe", "c.dll"]);
});

test("while a scan runs the list is headed Found so far and holds what has been found", () => {
    const { doc, els } = page();
    const s = S.progress(S.startScan(ready()), { scanned: 5, findings: 1, current_dir: "C:\\x", new_findings: [found[1]] });
    Screen.drawResults(doc, els, s);
    assert.equal(els.list.querySelector(".lead").textContent, "Found so far");
    assert.equal(els.list.getAttribute("aria-label"), "Found so far");
    assert.deepEqual(rowItems(els).map(r => r.querySelector(".name").textContent), ["b.zip"]);
    Screen.drawResults(doc, els, withResults());
    assert.equal(els.list.querySelector(".lead"), null);
    assert.equal(els.list.getAttribute("aria-label"), "Results");
});

test("a file name or reason with markup in it is shown as text, and drawing again replaces the rows", () => {
    const { doc, els } = page();
    const bad = [finding("C:\\Users\\Meera\\Downloads\\x", "Malicious", 90, "<img src=x onerror=alert(1)>.exe")];
    const s = S.finish(S.startScan(ready()), report(bad));
    Screen.drawResults(doc, els, s);
    Screen.drawResults(doc, els, s);
    assert.equal(rowItems(els).length, 1);
    assert.equal(rowItems(els)[0].querySelector(".name").textContent, "<img src=x onerror=alert(1)>.exe");
    assert.equal(els.list.querySelectorAll("img").length, 0);
});

// --- the single-file result ---

const FILE = "C:\\Users\\Meera\\Downloads\\invoice.pdf.exe";
const checked = (verdict, score, reasons = [], name = "invoice.pdf.exe") =>
    S.showFile(ready(), { file_name: name, sha256: "9f3a41", verdict, score, contributions: reasons.map(reason => ({ reason, points: 10 })) }, FILE);

test("a malicious file: the verdict word, its score, every reason, the path and the SHA-256", () => {
    const { doc, els } = page();
    Screen.drawDetail(doc, els, checked("Malicious", 92, ["EXTENSION_MASQUERADE", "HIGH_ENTROPY_EXECUTABLE"]));
    const panel = els.detail;
    assert.ok(panel.querySelector(".verd").classList.contains("bad"));
    assert.equal(panel.querySelector(".word").textContent, "Likely malicious");
    assert.equal(panel.querySelector(".s").textContent, "92");
    assert.equal(panel.querySelector(".why-title").textContent, "Why it was flagged");
    assert.deepEqual(panel.querySelector(".why-l").querySelectorAll("li").map(li => li.textContent),
        ["The file type does not match its name", "Executable looks packed or encrypted"]);
    assert.equal(panel.querySelector(".path").textContent, FILE);
    assert.equal(panel.querySelector(".sha").textContent, "9f3a41");
});

test("a suspicious file and a clean file have their own word, class and icon", () => {
    const { doc, els } = page();
    Screen.drawDetail(doc, els, checked("Suspicious", 41, ["ZIP_CONTAINS_EXECUTABLE_ENTRY"]));
    assert.ok(els.detail.querySelector(".verd").classList.contains("sus"));
    assert.equal(els.detail.querySelector(".word").textContent, "Worth a look");
    const sus = els.detail.querySelector("svg").children.map(c => c.getAttribute("d")).join("|");
    Screen.drawDetail(doc, els, checked("Clean", 3));
    assert.ok(els.detail.querySelector(".verd").classList.contains("ok"));
    assert.equal(els.detail.querySelector(".word").textContent, "Clean");
    assert.equal(els.detail.querySelector(".why-title").textContent, "What was found");
    assert.deepEqual(els.detail.querySelector(".why-l").querySelectorAll("li").map(li => li.textContent), ["No signs of malware were found."]);
    assert.notEqual(els.detail.querySelector("svg").children.map(c => c.getAttribute("d")).join("|"), sus);
});

test("a file that is not clean but has no reasons says so", () => {
    const { doc, els } = page();
    Screen.drawDetail(doc, els, checked("Suspicious", 20));
    assert.deepEqual(els.detail.querySelector(".why-l").querySelectorAll("li").map(li => li.textContent), ["No reasons were recorded."]);
});

test("the path falls back to the file name, and offers to check another file", () => {
    const { doc, els } = page();
    Screen.drawDetail(doc, els, S.showFile(ready(), { file_name: "a.exe", verdict: "Clean", score: 1 }, ""));
    assert.equal(els.detail.querySelector(".path").textContent, "a.exe");
    assert.equal(els.detail.querySelector(".sha").textContent, "");
    const again = els.detail.querySelector('[data-action="pick-file"]');
    assert.equal(again.textContent, "Check another file\u2026");
});

test("the detail is empty in every other phase, and drawing again replaces it", () => {
    const { doc, els } = page();
    Screen.drawDetail(doc, els, checked("Clean", 1));
    Screen.drawDetail(doc, els, checked("Clean", 1));
    assert.equal(els.detail.querySelectorAll(".verd").length, 1);
    for (const state of [ready(), S.startScan(ready()), S.fail(ready(), "x"), withResults()]) {
        Screen.drawDetail(doc, els, state);
        assert.equal(els.detail.children.length, 0);
    }
});

test("a file name, reason or path with markup in it is shown as text in the detail", () => {
    const { doc, els } = page();
    const s = S.showFile(ready(), { file_name: "x", sha256: "<u>", verdict: "Malicious", score: 9,
        contributions: [{ reason: "<script>alert(1)</script>", points: 1 }] }, "C:\\<i>p</i>\\x");
    Screen.drawDetail(doc, els, s);
    assert.equal(els.detail.querySelector(".path").textContent, "C:\\<i>p</i>\\x");
    assert.equal(els.detail.querySelector(".why-l").querySelector("li").textContent, "<script>alert(1)</script>");
    assert.equal(els.detail.querySelector(".sha").textContent, "<u>");
    for (const tag of ["script", "i", "u"]) assert.equal(els.detail.querySelectorAll(tag).length, 0, tag);
});

test("no chips while a scan runs, only after it ends", () => {
    const { doc, els } = page();
    const s = S.progress(S.startScan(ready()), { scanned: 5, findings: 2, current_dir: "C:\\x", new_findings: [found[0], found[1]] });
    Screen.drawResults(doc, els, s);
    assert.ok(els.chips.classList.contains("hidden"));
    assert.equal(els.chips.children.length, 0);
    assert.equal(rowItems(els).length, 2, "the findings so far are still listed");
    Screen.drawResults(doc, els, S.finish(s, report(found)));
    assert.equal(els.chips.classList.contains("hidden"), false);
});

test("every button the Scan screen draws has a name a screen reader can read", () => {
    const { doc, els } = page();
    const custom = S.addFolder(S.setMode(ready(), "custom"), "C:\\Users\\Meera\\Pictures");
    Screen.drawSidebar(doc, els, custom);
    Screen.drawResults(doc, els, withResults());
    for (const part of [els.side, els.chips, els.list]) {
        const buttons = part.querySelectorAll("button");
        assert.ok(buttons.length > 0);
        for (const b of buttons) {
            assert.ok(b.textContent.trim() !== "" || (b.getAttribute("aria-label") || "") !== "", "a button has no name");
        }
    }
});

// --- motion on the result list ---

const many = Array.from({ length: 7 }, (_, i) => finding(DOWN + `f${i}.exe`, "Malicious", 90 - i));
const manyResults = () => S.finish(S.startScan(ready()), report(many));
const risen = els => rowItems(els).map(r => r.classList.contains("rise"));

test("the first five rows rise in, staggered, when results first appear", () => {
    const { doc, els } = page();
    Screen.drawResults(doc, els, manyResults());
    assert.deepEqual(risen(els), [true, true, true, true, true, false, false]);
    assert.ok(rowItems(els)[3].classList.contains("r3"));
});

test("the same results drawn again, filtered or with a row opened, do not rise again", () => {
    const { doc, els } = page();
    Screen.drawResults(doc, els, manyResults());
    Screen.drawResults(doc, els, manyResults());
    assert.ok(risen(els).every(r => r === false));
});

test("rows found during a scan do not rise, and the finished list does", () => {
    const { doc, els } = page();
    const scanning = S.startScan(ready());
    Screen.drawResults(doc, els, scanning);
    Screen.drawResults(doc, els, S.progress(scanning, { findings: many.slice(0, 2), files_checked: 5 }));
    assert.ok(risen(els).every(r => r === false));
    Screen.drawResults(doc, els, manyResults());
    assert.equal(risen(els)[0], true);
});
