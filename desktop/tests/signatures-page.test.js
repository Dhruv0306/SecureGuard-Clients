import test from "node:test";
import assert from "node:assert/strict";
import { load, viewPage, deferred } from "./views-page.js";
import { fakeInvoke, tick } from "./scan-page.js";

const context = load("icons.js", "scan-view.js", "view-model.js", "signatures-page.js");
const NOW = new Date(2026, 10, 28);
const AT = new Date(2026, 10, 11, 18, 2).getTime() / 1000;
const OK = { new_signatures: 214, total_signatures: 48731, feed_errors: [], retry_after_secs: null };

function open(extra = {}) {
    const { doc, els } = viewPage({
        "sg-lead": "p", "sg-sync": "button", "sg-result": "p",
        "sg-key": "input", "sg-save": "button", "sg-remove": "button", "sg-key-status": "p",
    });
    const { invoke, calls } = fakeInvoke({
        signature_status_cmd: { total: 48731, last_checked_at: AT },
        auth_key_status_cmd: { source: "none", configured: false, saved: false },
        sync_signatures_cmd: OK, ...extra,
    });
    const busy = [];
    const api = context.SignaturesPage.start({ doc, invoke, now: () => NOW, onSyncChange: b => busy.push(b), log: () => {} });
    const sent = name => calls.filter(c => c[0] === name);
    return { els, api, busy, sent };
}

test("the lead shows the count and the last check", async () => {
    const { els, api } = open();
    assert.equal(els["sg-lead"].textContent, "Loading signature status\u2026");
    await api.ready;
    assert.equal(els["sg-lead"].textContent, "48,731 signatures. Last checked 11 Nov, 18:02.");
});

test("a status that cannot be read says so", async () => {
    const { els, api } = open({ signature_status_cmd: () => { throw "locked"; } });
    await api.ready;
    assert.equal(els["sg-lead"].textContent, "Signature status could not be loaded.");
});

test("a sync reports busy, shows the result and reloads the lead; a second click sends nothing", async () => {
    const run = deferred();
    const { els, api, busy, sent } = open({ sync_signatures_cmd: () => run.promise });
    await api.ready;
    els["sg-sync"].click();
    els["sg-sync"].click();
    assert.equal(els["sg-result"].textContent, "Syncing\u2026");
    assert.equal(els["sg-sync"].disabled, true);
    run.resolve(OK);
    await tick();
    assert.equal(sent("sync_signatures_cmd").length, 1);
    assert.deepEqual(busy, [true, false]);
    assert.equal(els["sg-result"].textContent, "Synced 214 new (48,731 total)");
    assert.equal(sent("signature_status_cmd").length, 2);
    assert.equal(els["sg-sync"].disabled, false);
});

test("a failed sync has the error style, and the next good one clears it", async () => {
    let fail = true;
    const { els, api } = open({ sync_signatures_cmd: () => { if (fail) throw "offline"; return OK; } });
    await api.ready;
    els["sg-sync"].click();
    await tick();
    assert.equal(els["sg-result"].className, "msg err");
    assert.equal(els["sg-result"].querySelectorAll("svg").length, 1);
    fail = false;
    els["sg-sync"].click();
    await tick();
    assert.equal(els["sg-result"].className, "msg");
    assert.equal(els["sg-result"].querySelectorAll("svg").length, 0);
});

test("no sync starts while a scan runs", async () => {
    const { els, api, sent } = open();
    await api.ready;
    api.setScanning(true);
    els["sg-sync"].click();
    assert.equal(sent("sync_signatures_cmd").length, 0);
    assert.equal(els["sg-sync"].disabled, true);
});
