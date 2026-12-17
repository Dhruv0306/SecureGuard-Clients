import test from "node:test";
import assert from "node:assert/strict";
import { load, viewPage, deferred } from "./views-page.js";
import { fakeInvoke, tick } from "./scan-page.js";

const context = load("icons.js", "scan-view.js", "view-model.js", "history-page.js");
const file = (name, verdict = "Clean") => ({ file_name: name, sha256: "d41a07c3", verdict, score: 3 });

function open(answer) {
    const { doc, els } = viewPage({ "hv-note": "p", "hv-list": "ul" });
    const { invoke, calls } = fakeInvoke({ recent_scans_cmd: answer });
    const api = context.HistoryPage.start({ doc, invoke, log: () => {} });
    return { els, calls, api };
}
const names = els => els["hv-list"].querySelectorAll(".name").map(n => n.textContent);

test("History asks for 20 results and draws a row for each", async () => {
    const { els, calls, api } = open([file("a.exe", "Malicious"), file("b.txt")]);
    await api.ready;
    assert.equal(calls[0][1].limit, 20);
    assert.deepEqual(names(els), ["a.exe", "b.txt"]);
    assert.match(els["hv-list"].children[0].textContent, /SHA-256 d41a07c3Likely malicious3/);
    assert.equal(els["hv-list"].children[0].className, "hist bad");
    assert.equal(els["hv-note"].textContent, "");
});

test("loading, then empty, are each said", async () => {
    const answer = deferred();
    const { els, api } = open(() => answer.promise);
    assert.equal(els["hv-note"].textContent, "Loading history\u2026");
    answer.resolve([]);
    await api.ready;
    assert.equal(els["hv-note"].textContent, "No saved results yet.");
});

test("a first load that fails says so; a later failure keeps the rows", async () => {
    let fail = true;
    const { els, api } = open(() => { if (fail) throw "locked"; return [file("a")]; });
    await api.ready;
    assert.equal(els["hv-note"].textContent, "History could not be loaded.");
    fail = false;
    await api.refresh();
    fail = true;
    await api.refresh();
    assert.deepEqual(names(els), ["a"]);
    assert.equal(els["hv-note"].textContent, "");
});

test("an older answer that arrives late does not replace a newer one", async () => {
    const first = deferred();
    const answers = [first.promise, Promise.resolve([file("new")])];
    const { els, api } = open(() => answers.shift());
    await api.refresh();
    first.resolve([file("old")]);
    await tick();
    assert.deepEqual(names(els), ["new"]);
});

test("a file name with markup in it is shown as text", async () => {
    const { els, api } = open([file("<img src=x>")]);
    await api.ready;
    assert.deepEqual(names(els), ["<img src=x>"]);
});
