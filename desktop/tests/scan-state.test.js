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

test("copy review: no em dash or en dash in the source", () => {
    assert.ok(!/[\u2013\u2014]/.test(fs.readFileSync(new URL("../src/scan-state.js", import.meta.url), "utf8")));
});
