// Checks the Scan screen's controller (desktop/src/scan-controller.js): it joins
// the state, the drawing and the commands. The page is the small fake document
// and the commands are a table of answers, so the whole screen runs in Node.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { scanPage, fakeInvoke, tick, QUICK, FULL } from "./scan-page.js";

const context = {};
context.window = context;
for (const file of ["icons.js", "scan-view.js", "view-model.js", "scan-state.js", "scan-screen.js", "panel.js", "scan-controller.js"]) {
    vm.runInNewContext(fs.readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8"), context);
}
const Controller = context.ScanController;
// Objects made inside the vm have another realm's prototype; compare plain copies.
const plain = value => JSON.parse(JSON.stringify(value));

const NOW = new Date(2026, 10, 28);
const WHEN = new Date(2026, 10, 11, 18, 2).getTime() / 1000;
const ANSWERS = {
    scan_places_cmd: { quick: QUICK, full: FULL },
    signature_status_cmd: { total: 48731, last_checked_at: WHEN },
};

async function open(extra = {}, overrides = {}) {
    const { doc, els } = scanPage();
    const { invoke, calls } = fakeInvoke({ ...ANSWERS, ...extra });
    const listeners = {};
    const env = {
        doc, invoke, now: () => NOW, refreshHistory: async () => {}, onScanChange: () => {},
        listen: async (name, fn) => { (listeners[name] ||= []).push(fn); },
        dialog: { open: async () => null, confirm: async () => true },
        ...overrides,
    };
    const api = Controller.start(env);
    await api.ready;
    return { doc, els, calls, api, listeners, env };
}

const lines = els => els.lines.children.map(c => c.textContent);
const checkboxes = els => els.side.querySelectorAll("[data-path]");
const modeButton = (els, mode) => els.mode.querySelectorAll("[data-mode]").find(b => b.getAttribute("data-mode") === mode);

test("opening the screen asks for the places and the signature status once, then draws the idle screen", async () => {
    const { els, calls } = await open();
    assert.deepEqual(calls.map(c => c[0]).sort(), ["scan_places_cmd", "signature_status_cmd"]);
    assert.equal(els.headline.textContent, "Ready to scan.");
    assert.deepEqual(lines(els), ["Quick scan checks 3 folders. Signatures last checked 11 Nov, 18:02."]);
    assert.equal(els.targets.textContent, "Downloads, Desktop, Documents");
    assert.equal(checkboxes(els).length, 3);
    assert.equal(els.go.disabled, false);
});

test("if the places or the status cannot be read the screen still draws and nothing throws", async () => {
    const { els } = await open({ scan_places_cmd: () => { throw "boom"; }, signature_status_cmd: () => { throw "boom"; } });
    assert.equal(els.headline.textContent, "Ready to scan.");
    assert.deepEqual(lines(els), ["Quick scan checks 0 folders. Signatures have not been checked yet."]);
    assert.equal(els.go.disabled, true);
});

test("choosing Full redraws the toolbar, the sidebar and the sentence", async () => {
    const { els } = await open();
    modeButton(els, "full").click();
    assert.equal(els.side.querySelector(".side-title").textContent, "Full scan checks");
    assert.equal(els.targets.textContent, "Downloads, Desktop, Documents, C:, D:");
    assert.equal(lines(els)[0], "Full scan checks 3 folders and 2 drives, so it can take a long time.");
    assert.equal(modeButton(els, "full").getAttribute("aria-checked"), "true");
});

test("the arrow keys move between the modes, wrap around, and keep focus on the chosen one", async () => {
    const { els, doc } = await open();
    const quick = modeButton(els, "quick");
    quick.dispatch("keydown", { key: "ArrowRight" });
    assert.equal(modeButton(els, "full").getAttribute("aria-checked"), "true");
    assert.equal(doc.activeElement, modeButton(els, "full"));
    modeButton(els, "full").dispatch("keydown", { key: "ArrowLeft" });
    assert.equal(modeButton(els, "quick").getAttribute("aria-checked"), "true");
    quick.dispatch("keydown", { key: "ArrowLeft" });
    assert.equal(modeButton(els, "custom").getAttribute("aria-checked"), "true", "wraps from the first to the last");
    modeButton(els, "custom").dispatch("keydown", { key: "ArrowDown" });
    assert.equal(modeButton(els, "quick").getAttribute("aria-checked"), "true", "wraps from the last to the first");
    quick.dispatch("keydown", { key: "a" });
    assert.equal(modeButton(els, "quick").getAttribute("aria-checked"), "true", "other keys do nothing");
});

test("unticking a place updates the field and the sentence, and focus stays on the box", async () => {
    const { els, doc } = await open();
    const box = checkboxes(els)[1];
    box.focus();
    box.checked = false;
    box.dispatch("change");
    assert.equal(els.targets.textContent, "Downloads, Documents");
    assert.equal(lines(els)[0].slice(0, 28), "Quick scan checks 2 folders.");
    assert.equal(doc.activeElement.getAttribute("data-path"), QUICK[1].path);
    assert.ok(checkboxes(els).includes(doc.activeElement), "focus is on the box that is on the page now, not the one that was replaced");
    assert.equal(checkboxes(els)[1].checked, false);
});

test("with every place unticked Scan is off", async () => {
    const { els } = await open();
    for (const path of QUICK.map(p => p.path)) {
        const box = checkboxes(els).find(b => b.getAttribute("data-path") === path);
        box.dispatch("change");
    }
    assert.equal(els.go.disabled, true);
    assert.equal(els.targets.textContent, "No folders chosen");
});

test("something else being busy turns Scan off, and not busy turns it back on", async () => {
    const { els, api } = await open();
    api.setBusy(true);
    assert.equal(els.go.disabled, true);
    api.setBusy(false);
    assert.equal(els.go.disabled, false);
    assert.equal(api.isScanning(), false);
});

// --- running a scan ---

const f = (path, verdict, score) => ({
    path, result: { file_name: path.split("\\").pop(), sha256: "ab", verdict, score, contributions: [{ reason: "HIGH_ENTROPY_EXECUTABLE", points: 30 }] },
});
const A = f("C:\\Users\\Meera\\Downloads\\a.exe", "Malicious", 92);
const B = f("C:\\Users\\Meera\\Desktop\\b.zip", "Suspicious", 41);
const report = (findings, over = {}) => ({
    findings, scanned: 14209, clean: 14209 - findings.length, suspicious: findings.filter(x => x.result.verdict === "Suspicious").length,
    malicious: findings.filter(x => x.result.verdict === "Malicious").length, elapsed_ms: 38250, stop_reason: "completed",
    skipped_excluded: 0, skipped_too_large: 0, skipped_links_or_special: 0, unreadable_files: 0, unreadable_dirs: 0, ...over,
});
// A scan that ends when the test says so.
function slowScan() {
    const scan = { end: null };
    scan.command = () => new Promise(resolve => { scan.end = resolve; });
    return scan;
}
const progressOf = (open, payload) => open.listeners["scan-progress"].forEach(fn => fn({ payload }));
const names = els => els.list.querySelectorAll(".name").map(n => n.textContent);

test("a Quick scan with every place ticked runs the quick command, shows progress, then the result", async () => {
    const scan = slowScan();
    const changes = [];
    let refreshed = 0;
    const o = await open({ scan_quick_cmd: scan.command }, { onScanChange: v => changes.push(v), refreshHistory: async () => { refreshed += 1; } });
    o.els.go.click();
    await tick();
    assert.deepEqual(plain(o.calls.filter(c => c[0] === "scan_quick_cmd")), [["scan_quick_cmd", {}]]);
    assert.equal(o.els.headline.textContent, "Checking your files.");
    assert.equal(o.els.go.textContent, "Cancel");
    assert.equal(o.api.isScanning(), true);
    assert.equal(o.els.progress.classList.contains("hidden"), false);

    progressOf(o, { scanned: 4210, findings: 1, current_dir: "C:\\Users\\Meera\\Downloads", new_findings: [A] });
    assert.deepEqual(lines(o.els), ["Scanned 4,210 files, 1 flagged in \u2026\\Downloads"]);
    assert.deepEqual(names(o.els), ["a.exe"]);

    scan.end(report([A, B]));
    await tick();
    assert.equal(o.els.headline.textContent, "One file needs your attention.");
    assert.equal(o.els.go.textContent, "Scan");
    assert.equal(o.api.isScanning(), false);
    assert.deepEqual(names(o.els), ["a.exe", "b.zip"]);
    assert.equal(o.els.chips.querySelectorAll("[data-chip]").length, 3);
    assert.equal(refreshed, 1);
    assert.deepEqual(changes, [true, false]);
});

test("a Quick scan with some places unticked scans only those, as a selected scan", async () => {
    const o = await open({ scan_selected_cmd: report([]) });
    checkboxes(o.els)[1].dispatch("change");
    o.els.go.click();
    await tick();
    assert.deepEqual(plain(o.calls.filter(c => c[0] === "scan_selected_cmd")), [[
        "scan_selected_cmd", { paths: [QUICK[0].path, QUICK[2].path], preset: "quick", recursive: true }]]);
    assert.equal(o.els.headline.textContent, "Nothing looks wrong.");
});

test("Full asks first with the existing wording, does nothing when declined, and runs when accepted", async () => {
    const asked = [];
    let answer = false;
    const o = await open({ scan_full_cmd: report([]) }, { dialog: { open: async () => null, confirm: async (...a) => { asked.push(a); return answer; } } });
    modeButton(o.els, "full").click();
    o.els.go.click();
    await tick();
    assert.deepEqual(plain(asked), [["A full scan checks every drive and can take a long time. You can cancel at any time. Start?", { title: "Full scan", kind: "warning" }]]);
    assert.equal(o.calls.filter(c => c[0] === "scan_full_cmd").length, 0);
    assert.equal(o.els.headline.textContent, "Ready to scan.");
    answer = true;
    o.els.go.click();
    await tick();
    assert.equal(o.calls.filter(c => c[0] === "scan_full_cmd").length, 1);
    assert.equal(o.els.headline.textContent, "Nothing looks wrong.");
});

test("a scan that fails shows the error as the sentence and leaves Scan ready, without refreshing history", async () => {
    let refreshed = 0;
    const o = await open({ scan_quick_cmd: () => { throw "A scan is already running."; } }, { refreshHistory: async () => { refreshed += 1; } });
    o.els.go.click();
    await tick();
    assert.equal(o.els.headline.textContent, "The scan could not start.");
    assert.deepEqual(lines(o.els), ["A scan is already running."]);
    assert.equal(o.els.go.textContent, "Scan");
    assert.equal(o.els.go.disabled, false);
    assert.equal(refreshed, 0);
});

test("cancelling asks the backend once, shows Cancelling, and the scan then ends as stopped early", async () => {
    const scan = slowScan();
    const o = await open({ scan_quick_cmd: scan.command, cancel_scan_cmd: true });
    o.els.go.click();
    await tick();
    o.els.go.click();
    await tick();
    assert.equal(o.calls.filter(c => c[0] === "cancel_scan_cmd").length, 1);
    assert.equal(o.els.go.textContent, "Cancelling\u2026");
    assert.equal(o.els.go.disabled, true);
    o.els.go.click();
    await tick();
    assert.equal(o.calls.filter(c => c[0] === "cancel_scan_cmd").length, 1, "a second click does nothing");
    scan.end(report([A], { stop_reason: "cancelled", scanned: 8317 }));
    await tick();
    assert.equal(o.els.headline.textContent, "So far, one file needs your attention.");
    assert.equal(o.els.banner.textContent, "Scan cancelled. Showing what was found so far. 8,317 files checked.");
    assert.equal(o.els.go.textContent, "Scan");
});

test("a failing cancel request is logged and does not break the screen", async () => {
    const scan = slowScan();
    const logged = [];
    const o = await open({ scan_quick_cmd: scan.command, cancel_scan_cmd: () => { throw "no"; } }, { log: (...a) => logged.push(a) });
    o.els.go.click();
    await tick();
    o.els.go.click();
    await tick();
    assert.equal(logged.length, 1);
    scan.end(report([]));
    await tick();
    assert.equal(o.els.headline.textContent, "Nothing looks wrong.");
});

test("Scan does nothing when nothing is selected or when something else is busy", async () => {
    const o = await open({ scan_quick_cmd: report([]) });
    o.api.setBusy(true);
    o.els.go.click();
    await tick();
    assert.equal(o.calls.filter(c => c[0] === "scan_quick_cmd").length, 0);
    o.api.setBusy(false);
    for (const p of QUICK) checkboxes(o.els).find(b => b.getAttribute("data-path") === p.path).dispatch("change");
    o.els.go.click();
    await tick();
    assert.equal(o.calls.filter(c => c[0] === "scan_quick_cmd").length, 0);
});

test("a failure to refresh the history after a scan is logged and the result stays", async () => {
    const logged = [];
    const o = await open({ scan_quick_cmd: report([A]) }, { refreshHistory: async () => { throw "db"; }, log: (...a) => logged.push(a) });
    o.els.go.click();
    await tick();
    assert.equal(o.els.headline.textContent, "One file needs your attention.");
    assert.equal(logged.length, 1);
});

test("progress that arrives when no scan runs is ignored", async () => {
    const o = await open();
    progressOf(o, { scanned: 9, findings: 1, current_dir: "C:\\x", new_findings: [A] });
    assert.equal(o.els.headline.textContent, "Ready to scan.");
    assert.equal(o.els.list.children.length, 0);
});

// --- folders, one file, chips and rows ---

const PICS = "C:\\Users\\Meera\\Pictures";
const WORK = "D:\\Work";
const custom = o => modeButton(o.els, "custom").click();
const side = (o, name) => o.els.side.querySelector(`[data-action="${name}"]`);
const opened = [];
const dialogs = (answers) => ({
    open: async options => { opened.push(plain(options)); return answers.shift() ?? null; },
    confirm: async () => true,
});

test("Add a folder asks for a folder, adds it once, and a cancelled dialog adds nothing", async () => {
    opened.length = 0;
    const o = await open({}, { dialog: dialogs([PICS, PICS, null, WORK]) });
    custom(o);
    for (let i = 0; i < 4; i += 1) {
        side(o, "add-folder").click();
        await tick();
    }
    assert.deepEqual(opened, Array(4).fill({ directory: true, multiple: false }));
    assert.deepEqual(o.els.side.querySelectorAll(".n").map(n => n.textContent), ["\u2026\\Meera\\Pictures", "D:\\Work"]);
    assert.equal(o.els.targets.textContent, "\u2026\\Meera\\Pictures, D:\\Work");
    assert.equal(o.els.go.disabled, false);
});

test("a folder is removed with its remove button", async () => {
    const o = await open({}, { dialog: dialogs([PICS, WORK]) });
    custom(o);
    for (let i = 0; i < 2; i += 1) {
        side(o, "add-folder").click();
        await tick();
    }
    o.els.side.querySelectorAll("[data-remove]")[0].click();
    assert.deepEqual(o.els.side.querySelectorAll(".n").map(n => n.textContent), ["D:\\Work"]);
    o.els.side.querySelectorAll("[data-remove]")[0].click();
    assert.equal(o.els.go.disabled, true);
});

test("a Custom scan sends the chosen folders, the custom preset and the subfolder choice", async () => {
    const o = await open({ scan_selected_cmd: report([]) }, { dialog: dialogs([PICS, WORK]) });
    custom(o);
    for (let i = 0; i < 2; i += 1) {
        side(o, "add-folder").click();
        await tick();
    }
    const box = side(o, "recursive");
    box.checked = false;
    box.dispatch("change");
    o.els.go.click();
    await tick();
    assert.deepEqual(plain(o.calls.filter(c => c[0] === "scan_selected_cmd")), [[
        "scan_selected_cmd", { paths: [PICS, WORK], preset: "custom", recursive: false }]]);
    assert.equal(o.els.headline.textContent, "Nothing looks wrong.");
    assert.equal(side(o, "recursive").checked, false, "the choice survives the redraw");
});

test("while a scan runs the folder controls do nothing", async () => {
    const scan = slowScan();
    opened.length = 0;
    const o = await open({ scan_quick_cmd: scan.command }, { dialog: dialogs([PICS]) });
    o.els.go.click();
    await tick();
    modeButton(o.els, "custom").click();
    assert.equal(modeButton(o.els, "quick").getAttribute("aria-checked"), "true", "the mode cannot change mid-scan");
    scan.end(report([]));
    await tick();
    assert.equal(opened.length, 0);
});

test("Check one file shows the verdict, the details and the checked path, and refreshes the history", async () => {
    opened.length = 0;
    let refreshed = 0;
    const result = { file_name: "invoice.pdf.exe", sha256: "9f3a", verdict: "Malicious", score: 92, contributions: [{ reason: "EXTENSION_MASQUERADE", points: 40 }] };
    const o = await open({ scan_file_cmd: result }, { dialog: dialogs(["C:\\x\\invoice.pdf.exe"]), refreshHistory: async () => { refreshed += 1; } });
    custom(o);
    side(o, "pick-file").click();
    await tick();
    assert.deepEqual(opened, [{ multiple: false, directory: false }]);
    assert.deepEqual(plain(o.calls.filter(c => c[0] === "scan_file_cmd")), [["scan_file_cmd", { path: "C:\\x\\invoice.pdf.exe" }]]);
    assert.equal(o.els.headline.textContent, "This file is likely malicious.");
    assert.equal(o.els.detail.querySelector(".word").textContent, "Likely malicious");
    assert.equal(o.els.targets.textContent, "C:\\x\\invoice.pdf.exe");
    assert.equal(refreshed, 1);
});

test("Check another file works from the result, and a cancelled dialog changes nothing", async () => {
    const o = await open({ scan_file_cmd: { file_name: "a.exe", verdict: "Clean", score: 1 } }, { dialog: dialogs(["C:\\a.exe", null, "C:\\b.exe"]) });
    custom(o);
    side(o, "pick-file").click();
    await tick();
    assert.equal(o.els.headline.textContent, "This file looks clean.");
    o.els.detail.querySelector('[data-action="pick-file"]').click();
    await tick();
    assert.equal(o.calls.filter(c => c[0] === "scan_file_cmd").length, 1, "the dialog was cancelled");
    assert.equal(o.els.headline.textContent, "This file looks clean.");
    o.els.detail.querySelector('[data-action="pick-file"]').click();
    await tick();
    assert.equal(o.calls.filter(c => c[0] === "scan_file_cmd").length, 2);
});

test("a file that cannot be checked shows the error, and a second click while checking is ignored", async () => {
    let end;
    const o = await open({ scan_file_cmd: () => new Promise((_, reject) => { end = reject; }) }, { dialog: dialogs(["C:\\a.exe", "C:\\b.exe"]) });
    custom(o);
    side(o, "pick-file").click();
    await tick();
    side(o, "pick-file").click();
    await tick();
    assert.equal(o.calls.filter(c => c[0] === "scan_file_cmd").length, 1);
    end("The file could not be read.");
    await tick();
    assert.equal(o.els.headline.textContent, "The scan could not start.");
    assert.deepEqual(lines(o.els), ["The file could not be read."]);
});

test("a chip filters the rows to its place and the All chip shows everything again", async () => {
    const o = await open({ scan_quick_cmd: report([A, B, f("C:\\Users\\Meera\\Downloads\\c.dll", "Suspicious", 50)]) });
    o.els.go.click();
    await tick();
    const chip = name => o.els.chips.querySelectorAll("[data-chip]").find(c => c.textContent.startsWith(name));
    chip("Desktop").click();
    assert.deepEqual(names(o.els), ["b.zip"]);
    assert.equal(chip("Desktop").getAttribute("aria-pressed"), "true");
    chip("All").click();
    assert.deepEqual(names(o.els), ["a.exe", "c.dll", "b.zip"]);
});

test("a row opens in place, opening another closes the first, and clicking the open one closes it", async () => {
    const o = await open({ scan_quick_cmd: report([A, B]) });
    o.els.go.click();
    await tick();
    const head = i => o.els.list.querySelectorAll(".row-head")[i];
    head(0).click();
    assert.equal(o.els.list.querySelectorAll(".open").length, 1);
    assert.equal(head(0).getAttribute("aria-expanded"), "true");
    head(1).click();
    assert.equal(o.els.list.querySelectorAll(".open").length, 1);
    assert.equal(head(0).getAttribute("aria-expanded"), "false");
    assert.equal(head(1).getAttribute("aria-expanded"), "true");
    head(1).click();
    assert.equal(o.els.list.querySelectorAll(".open").length, 0);
});

test("a new scan clears the filter and the open row", async () => {
    const o = await open({ scan_quick_cmd: report([A, B]) });
    o.els.go.click();
    await tick();
    o.els.list.querySelectorAll(".row-head")[0].click();
    o.els.chips.querySelectorAll("[data-chip]")[2].click();
    o.els.go.click();
    await tick();
    assert.equal(o.els.list.querySelectorAll(".open").length, 0);
    assert.equal(o.els.chips.querySelector(".on").textContent.startsWith("All"), true);
});

test("a dialog that answers with a list gives its first folder", async () => {
    const o = await open({}, { dialog: dialogs([[PICS]]) });
    custom(o);
    side(o, "add-folder").click();
    await tick();
    assert.deepEqual(o.els.side.querySelectorAll(".n").map(n => n.textContent), ["\u2026\\Meera\\Pictures"]);
});

test("during a Custom scan the add button does not open the dialog", async () => {
    const scan = slowScan();
    opened.length = 0;
    const o = await open({ scan_selected_cmd: scan.command }, { dialog: dialogs([PICS, WORK]) });
    custom(o);
    side(o, "add-folder").click();
    await tick();
    o.els.go.click();
    await tick();
    assert.equal(o.api.isScanning(), true);
    side(o, "add-folder").click();
    await tick();
    assert.equal(opened.length, 1, "only the first add opened a dialog");
    scan.end(report([]));
    await tick();
});

test("refreshStatus redraws the lines with the newest signature check time", async () => {
    let at = WHEN;
    const { els, api } = await open({ signature_status_cmd: () => ({ total: 48731, last_checked_at: at }) });
    at = new Date(2026, 10, 20, 9, 30).getTime() / 1000;
    await api.refreshStatus();
    assert.match(lines(els).join(" "), /20 Nov, 09:30/);
});

test("a failed refreshStatus keeps the old line and does not reject", async () => {
    let fail = false;
    const { els, api } = await open({ signature_status_cmd: () => { if (fail) throw "locked"; return { total: 1, last_checked_at: WHEN }; } });
    fail = true;
    await api.refreshStatus();
    assert.match(lines(els).join(" "), /11 Nov, 18:02/);
});

// --- the panel for what a scan checks (narrow layout) ---

const narrow = () => ({ matches: true, addEventListener() {} });

test("a narrow window gets the panel: the bar becomes a button that opens the sidebar block", async () => {
    const { els } = await open({}, { matchMedia: narrow });
    assert.equal(els.targets.getAttribute("role"), "button");
    els.targets.click();
    assert.ok(els.side.classList.contains("shown"));
});

test("a wide window, or no matchMedia, leaves the bar alone", async () => {
    const wide = await open({}, { matchMedia: () => ({ matches: false, addEventListener() {} }) });
    assert.equal(wide.els.targets.getAttribute("role"), null);
    const none = await open();
    assert.equal(none.els.targets.getAttribute("role"), null);
});

test("starting a scan closes the open panel", async () => {
    const { els } = await open({ scan_quick_cmd: () => new Promise(() => {}) }, { matchMedia: narrow });
    els.targets.click();
    els.go.click();
    await tick();
    assert.equal(els.side.classList.contains("shown"), false);
    assert.equal(els.scrim.hidden, true);
});

test("ticking a folder in the open panel redraws it without closing it or losing focus", async () => {
    const { doc, els } = await open({}, { matchMedia: narrow });
    els.targets.click();
    checkboxes(els)[1].focus();
    checkboxes(els)[1].click();
    await tick();
    assert.ok(els.side.classList.contains("shown"));
    assert.ok(els.side.contains(doc.activeElement), "focus left the panel");
    assert.equal(doc.activeElement.getAttribute("data-path"), QUICK[1].path);
});
