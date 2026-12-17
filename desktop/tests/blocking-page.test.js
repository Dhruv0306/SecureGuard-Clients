import test from "node:test";
import assert from "node:assert/strict";
import { load, viewPage, deferred } from "./views-page.js";
import { fakeInvoke, tick } from "./scan-page.js";

const context = load("icons.js", "scan-view.js", "blocking-page.js");
const OFF = { supported: true, running: false, reason: "" };
const ON = { supported: true, running: true, reason: "" };

function open(extra = {}) {
    const { doc, els } = viewPage({
        "bl-lead": "p", "bl-enable": "button", "bl-status": "p",
        "bl-domain": "input", "bl-block": "button", "bl-count": "h2", "bl-list": "ul",
    });
    const { invoke, calls } = fakeInvoke({
        helper_status_cmd: OFF, list_blocked_domains_cmd: ["a.example", "b.example", "c.example"], ...extra,
    });
    const api = context.BlockingPage.start({ doc, invoke, log: () => {} });
    const sent = name => calls.filter(c => c[0] === name);
    return { doc, els, api, sent };
}

test("off offers Enable and makes Block secondary; on does not", async () => {
    const off = open();
    assert.equal(off.els["bl-lead"].textContent, "Checking site blocking\u2026");
    await off.api.ready;
    assert.match(off.els["bl-lead"].textContent, /^Site blocking is off\./);
    assert.equal(off.els["bl-enable"].hidden, false);
    assert.equal(off.els["bl-block"].className, "btn2");
    const on = open({ helper_status_cmd: ON });
    await on.api.ready;
    assert.equal(on.els["bl-enable"].hidden, true);
    assert.equal(on.els["bl-block"].className, "");
});

test("two clicks on Enable ask once; success reloads the panel", async () => {
    const run = deferred();
    let status = OFF;
    const { els, api, sent } = open({ helper_status_cmd: () => status, enable_blocking_cmd: () => run.promise });
    await api.ready;
    els["bl-enable"].click();
    els["bl-enable"].click();
    assert.equal(els["bl-status"].textContent, "Waiting for your approval\u2026");
    status = ON;
    run.resolve(ON);
    await tick();
    assert.equal(sent("enable_blocking_cmd").length, 1);
    assert.equal(els["bl-status"].textContent, "");
    assert.equal(els["bl-enable"].hidden, true);
});

test("a declined Enable shows the backend text in the status line and keeps the button", async () => {
    const { els, api } = open({ enable_blocking_cmd: () => { throw "Approval was cancelled."; } });
    await api.ready;
    els["bl-enable"].click();
    await tick();
    assert.equal(els["bl-status"].textContent, "Approval was cancelled.");
    assert.equal(els["bl-status"].className, "msg err");
    assert.match(els["bl-lead"].textContent, /^Site blocking is off\./);
    assert.equal(els["bl-enable"].hidden, false);
});
