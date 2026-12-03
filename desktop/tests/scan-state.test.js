// Checks the Scan screen's state and its transitions (desktop/src/scan-state.js).
// Pure functions: no DOM, no Tauri. The scripts are loaded the way the page
// loads them (scan-view.js, view-model.js, then scan-state.js).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const context = {};
context.window = context;
for (const file of ["scan-view.js", "view-model.js", "scan-state.js"]) {
    vm.runInNewContext(fs.readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8"), context);
}
const S = context.ScanState;
const plain = value => JSON.parse(JSON.stringify(value));

const QUICK = [
    { path: "C:\\Users\\Meera\\Downloads", label: "Downloads" },
    { path: "C:\\Users\\Meera\\Desktop", label: "Desktop" },
    { path: "C:\\Users\\Meera\\Documents", label: "Documents" },
];
const FULL = [...QUICK, { path: "C:\\", label: "C:" }, { path: "D:\\", label: "D:" }];
const loaded = () => S.withPlaces(S.initial(), { quick: QUICK, full: FULL });

// Every transition returns a new state and leaves the one it was given alone.
function leavesInputAlone(state, change) {
    const before = JSON.stringify(state);
    const next = change(state);
    assert.equal(JSON.stringify(state), before, "the input state was changed");
    return plain(next);
}

test("the first state is idle on Quick with nothing loaded and subfolders on", () => {
    const s = plain(S.initial());
    assert.equal(s.mode, "quick");
    assert.equal(s.phase, "idle");
    assert.deepEqual(s.checked, []);
    assert.deepEqual(s.folders, []);
    assert.equal(s.recursive, true);
    assert.deepEqual(s.places, { quick: [], full: [] });
});

test("loading the places ticks every Quick place", () => {
    const s = leavesInputAlone(S.initial(), st => S.withPlaces(st, { quick: QUICK, full: FULL }));
    assert.deepEqual(s.checked, QUICK.map(p => p.path));
    assert.equal(s.places.full.length, 5);
});

test("reloading the places keeps the ticks of places that are still there and ticks new ones", () => {
    let s = loaded();
    s = S.togglePlace(s, QUICK[1].path);
    const more = [...QUICK, { path: "C:\\Users\\Meera\\Startup", label: "Startup" }];
    s = plain(S.withPlaces(s, { quick: more, full: more }));
    assert.deepEqual(s.checked, [QUICK[0].path, QUICK[2].path, "C:\\Users\\Meera\\Startup"]);
});

test("the mode can be changed to quick, full or custom, and anything else is ignored", () => {
    const s = loaded();
    assert.equal(leavesInputAlone(s, st => S.setMode(st, "full")).mode, "full");
    assert.equal(S.setMode(S.setMode(s, "custom"), "quick").mode, "quick");
    assert.equal(S.setMode(s, "weird").mode, "quick");
});

test("a place is ticked and unticked one at a time, in list order, and an unknown path is ignored", () => {
    let s = leavesInputAlone(loaded(), st => S.togglePlace(st, QUICK[0].path));
    assert.deepEqual(s.checked, [QUICK[1].path, QUICK[2].path]);
    s = plain(S.togglePlace(s, QUICK[0].path));
    assert.deepEqual(s.checked, QUICK.map(p => p.path), "back in list order, not at the end");
    assert.deepEqual(plain(S.togglePlace(loaded(), "C:\\nowhere")).checked, QUICK.map(p => p.path));
});

test("folders are added once, removed by path, and an empty path is ignored", () => {
    let s = leavesInputAlone(loaded(), st => S.addFolder(st, "D:\\Work"));
    assert.deepEqual(s.folders, ["D:\\Work"]);
    s = plain(S.addFolder(S.addFolder(S.addFolder(s, "D:\\Work"), "E:\\Pics"), ""));
    assert.deepEqual(s.folders, ["D:\\Work", "E:\\Pics"]);
    s = leavesInputAlone(s, st => S.removeFolder(st, "D:\\Work"));
    assert.deepEqual(s.folders, ["E:\\Pics"]);
    assert.deepEqual(plain(S.removeFolder(s, "not-there")).folders, ["E:\\Pics"]);
});

test("the subfolder choice is a flag", () => {
    assert.equal(leavesInputAlone(loaded(), st => S.setRecursive(st, false)).recursive, false);
    assert.equal(S.setRecursive(S.setRecursive(loaded(), false), true).recursive, true);
});

test("the list for each mode: Quick places, everything Full covers, and nothing for Custom", () => {
    const s = loaded();
    assert.equal(S.listFor(s).length, 3);
    assert.equal(S.listFor(S.setMode(s, "full")).length, 5);
    assert.equal(S.listFor(S.setMode(s, "custom")).length, 0);
});

test("a scan can start when something is selected and nothing runs", () => {
    const s = loaded();
    assert.equal(S.canScan(s), true);
    let none = s;
    for (const p of QUICK) none = S.togglePlace(none, p.path);
    assert.equal(S.canScan(none), false, "Quick with nothing ticked");
    assert.equal(S.canScan(S.setMode(none, "full")), true, "Full needs no ticks");
    assert.equal(S.canScan(S.setMode(s, "custom")), false, "Custom with no folders");
    assert.equal(S.canScan(S.addFolder(S.setMode(s, "custom"), "D:\\Work")), true);
    assert.equal(S.canScan({ ...plain(s), phase: "scanning" }), false);
});

test("the selection cannot be changed while a scan runs", () => {
    const running = { ...plain(loaded()), phase: "scanning" };
    assert.deepEqual(plain(S.setMode(running, "full")), running);
    assert.deepEqual(plain(S.togglePlace(running, QUICK[0].path)), running);
    assert.deepEqual(plain(S.addFolder(running, "D:\\Work")), running);
    assert.deepEqual(plain(S.removeFolder({ ...running, folders: ["D:\\Work"] }, "D:\\Work")), { ...running, folders: ["D:\\Work"] });
    assert.deepEqual(plain(S.setRecursive(running, false)), running);
});

// --- the life of one scan ---

const finding = (path, verdict, score) => ({ path, result: { file_name: path.split("\\").pop(), verdict, score, contributions: [] } });
const F_DOWN = finding("C:\\Users\\Meera\\Downloads\\a.exe", "Malicious", 92);
const F_DESK = finding("C:\\Users\\Meera\\Desktop\\b.zip", "Suspicious", 41);
const F_DOWN2 = finding("C:\\Users\\Meera\\Downloads\\c.dll", "Suspicious", 50);
const report = (findings, over = {}) => ({
    findings, scanned: 100, clean: 100 - findings.length, suspicious: findings.filter(f => f.result.verdict === "Suspicious").length,
    malicious: findings.filter(f => f.result.verdict === "Malicious").length, elapsed_ms: 38250, stop_reason: "completed",
    skipped_excluded: 0, skipped_too_large: 0, skipped_links_or_special: 0, unreadable_files: 0, unreadable_dirs: 0, ...over,
});

test("starting a scan clears the last result and the filter and remembers what was scanned", () => {
    let s = loaded();
    s = S.finish(S.startScan(s), report([F_DOWN]));
    s = S.setFilter(S.toggleRow(s, F_DOWN.path), "x");
    const next = leavesInputAlone(s, st => S.startScan(st));
    assert.equal(next.phase, "scanning");
    assert.equal(next.report, null);
    assert.equal(next.filter, "all");
    assert.equal(next.openRow, null);
    assert.deepEqual(next.live, []);
    assert.equal(next.scope.mode, "quick");
    assert.deepEqual(next.scope.places.map(p => p.label), ["Downloads", "Desktop", "Documents"]);
});

test("a scan does not start when nothing is selected or one is running", () => {
    let none = loaded();
    for (const p of QUICK) none = S.togglePlace(none, p.path);
    assert.equal(S.startScan(none).phase, "idle");
    const running = S.startScan(loaded());
    assert.equal(S.startScan(running), running);
});

test("only the ticked places are remembered for a Quick scan, and Custom folders get short labels", () => {
    const s = S.togglePlace(loaded(), QUICK[1].path);
    assert.deepEqual(S.startScan(s).scope.places.map(p => p.label), ["Downloads", "Documents"]);
    const c = S.addFolder(S.setMode(loaded(), "custom"), "C:\\Users\\Meera\\Pictures");
    assert.deepEqual(plain(S.startScan(c).scope.places), [{ path: "C:\\Users\\Meera\\Pictures", label: "\u2026\\Meera\\Pictures" }]);
    assert.equal(S.startScan(S.setMode(loaded(), "full")).scope.places.length, 5);
});

test("what was scanned stays as it was when the mode changes afterwards", () => {
    const done = S.finish(S.startScan(loaded()), report([F_DOWN]));
    const later = S.setMode(done, "custom");
    assert.equal(later.scope.mode, "quick");
    assert.equal(S.chips(later)[1].label, "Downloads");
});

test("progress adds each new finding once, keeps the numbers, and is ignored when no scan runs", () => {
    let s = S.startScan(loaded());
    s = leavesInputAlone(s, st => S.progress(st, { scanned: 10, findings: 1, current_dir: "C:\\x", new_findings: [F_DOWN] }));
    s = plain(S.progress(s, { scanned: 20, findings: 2, current_dir: "C:\\y", new_findings: [F_DOWN, F_DESK] }));
    assert.deepEqual(s.live.map(f => f.path), [F_DOWN.path, F_DESK.path]);
    assert.equal(s.progress.scanned, 20);
    const idle = loaded();
    assert.equal(S.progress(idle, { scanned: 1, new_findings: [F_DOWN] }), idle);
});

test("finishing keeps the report, drops the live list and the progress", () => {
    let s = S.progress(S.startScan(loaded()), { scanned: 5, findings: 1, new_findings: [F_DOWN] });
    s = leavesInputAlone(s, st => S.finish(st, report([F_DOWN, F_DESK])));
    assert.equal(s.phase, "done");
    assert.equal(s.report.findings.length, 2);
    assert.deepEqual(s.live, []);
    assert.equal(s.progress, null);
});

test("a failure and a single-file result each have their own phase and clear the progress", () => {
    const running = S.progress(S.startScan(loaded()), { scanned: 5, findings: 0, new_findings: [] });
    const failed = leavesInputAlone(running, st => S.fail(st, "A scan is already running."));
    assert.equal(failed.phase, "error");
    assert.equal(failed.error, "A scan is already running.");
    assert.equal(failed.progress, null);
    const file = plain(S.showFile(loaded(), { file_name: "a.exe", verdict: "Clean", score: 3 }));
    assert.equal(file.phase, "file");
    assert.equal(file.fileResult.file_name, "a.exe");
});

test("one row is open at a time, and opening the open one closes it", () => {
    let s = loaded();
    s = S.toggleRow(s, "a");
    assert.equal(s.openRow, "a");
    s = S.toggleRow(s, "b");
    assert.equal(s.openRow, "b");
    assert.equal(S.toggleRow(s, "b").openRow, null);
});

test("chips, filter and rows follow the findings of the scan", () => {
    let s = S.finish(S.startScan(loaded()), report([F_DOWN, F_DESK, F_DOWN2]));
    assert.deepEqual(plain(S.chips(s).map(c => [c.label, c.count])), [["All", 3], ["Downloads", 2], ["Desktop", 1]]);
    assert.deepEqual(plain(S.rows(s).map(r => r.name)), ["a.exe", "c.dll", "b.zip"], "malicious first, then by score");
    s = S.setFilter(s, QUICK[0].path);
    assert.deepEqual(plain(S.rows(s).map(r => r.name)), ["a.exe", "c.dll"]);
    s = S.toggleRow(s, F_DOWN2.path);
    assert.deepEqual(plain(S.rows(s).map(r => [r.name, r.open])), [["a.exe", false], ["c.dll", true]]);
});

test("during a scan the rows are the findings found so far", () => {
    const s = S.progress(S.startScan(loaded()), { scanned: 5, findings: 1, new_findings: [F_DESK] });
    assert.deepEqual(plain(S.rows(s).map(r => r.name)), ["b.zip"]);
    assert.deepEqual(plain(S.rows(loaded())), []);
});

test("the sentence input says what the screen shows in each phase", () => {
    const VM = context.ViewModel;
    const when = new Date(2026, 10, 11, 18, 2).getTime() / 1000;
    const base = S.withStatus(loaded(), { total: 48731, last_checked_at: when });
    const now = new Date(2026, 10, 28);
    const text = st => plain(VM.summarySentence(S.summaryInput(st, now)));
    assert.deepEqual(text(base).lines, ["Quick scan checks 3 folders. Signatures last checked 11 Nov, 18:02."]);
    assert.deepEqual(text(S.togglePlace(base, QUICK[0].path)).lines[0].slice(0, 28), "Quick scan checks 2 folders.");
    assert.deepEqual(text(S.setMode(base, "full")).lines[0], "Full scan checks 3 folders and 2 drives, so it can take a long time.");
    assert.equal(text(S.setMode(base, "custom")).headline, "Choose what to scan.");
    assert.equal(text(S.startScan(base)).headline, "Checking your files.");
    const done = S.finish(S.startScan(base), report([F_DOWN, F_DESK]));
    assert.equal(text(done).headline, "One file needs your attention.");
    assert.match(text(S.setMode(done, "full")).lines.join(" "), /^1 likely malicious, 1 worth a look\. Quick scan finished/);
    assert.equal(text(S.showFile(base, { file_name: "a.exe", verdict: "Clean", score: 3 })).headline, "This file looks clean.");
    assert.equal(text(S.fail(base, "nope")).headline, "The scan could not start.");
    assert.deepEqual(text(S.withStatus(loaded(), null)).lines, ["Quick scan checks 3 folders. Signatures have not been checked yet."]);
});

test("a single-file result remembers the path that was checked, and later phases forget it", () => {
    const s = plain(S.showFile(loaded(), { file_name: "a.exe", verdict: "Clean", score: 3 }, "C:\\x\\a.exe"));
    assert.equal(s.filePath, "C:\\x\\a.exe");
    assert.equal(plain(S.showFile(loaded(), { file_name: "a.exe", verdict: "Clean", score: 3 })).filePath, "");
    assert.equal(plain(S.startScan(s)).filePath, "");
});

test("asking to cancel marks the running scan as cancelling, and the end of the scan clears it", () => {
    const running = S.startScan(loaded());
    assert.equal(running.cancelling, false);
    const asked = leavesInputAlone(running, st => S.requestCancel(st));
    assert.equal(asked.cancelling, true);
    assert.equal(plain(S.finish(S.requestCancel(running), report([]))).cancelling, false);
    assert.equal(plain(S.fail(S.requestCancel(running), "x")).cancelling, false);
    const idle = loaded();
    assert.equal(S.requestCancel(idle), idle, "nothing to cancel when no scan runs");
});

test("something else being busy (a signature sync) stops a scan from starting and is shown by canScan", () => {
    const s = loaded();
    assert.equal(s.busy, false);
    const busy = leavesInputAlone(s, st => S.setBusy(st, true));
    assert.equal(busy.busy, true);
    assert.equal(S.canScan(S.setBusy(s, true)), false);
    assert.equal(S.startScan(S.setBusy(s, true)).phase, "idle");
    assert.equal(S.canScan(S.setBusy(S.setBusy(s, true), false)), true);
});

test("being busy does not change a scan that is already running or its result", () => {
    const running = S.startScan(loaded());
    assert.equal(S.setBusy(running, true).phase, "scanning");
    const done = S.finish(S.setBusy(running, true), report([]));
    assert.equal(done.phase, "done");
    assert.equal(done.busy, true);
});

test("copy review: no em dash or en dash in the source", () => {
    assert.ok(!/[\u2013\u2014]/.test(fs.readFileSync(new URL("../src/scan-state.js", import.meta.url), "utf8")));
});
