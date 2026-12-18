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
        "bl-all-hit": "label", "bl-all": "input", "bl-unblock-selected": "button",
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

const rows = els => els["bl-list"].querySelectorAll(".dname").map(n => n.textContent);
const unblock = (els, domain) => els["bl-list"].querySelectorAll("[data-unblock]").find(b => b.getAttribute("data-unblock") === domain);
const domainsSent = sent => sent("unblock_domain_cmd").map(c => c[1].domain);

test("the list shows the count, and each Unblock names its domain", async () => {
    const { els, api } = open();
    await api.ready;
    assert.equal(els["bl-count"].textContent, "Blocked domains, 3");
    assert.deepEqual(rows(els), ["a.example", "b.example", "c.example"]);
    assert.equal(unblock(els, "a.example").getAttribute("aria-label"), "Unblock a.example");
});

test("an empty list has no count; a list that cannot load says so", async () => {
    const none = open({ list_blocked_domains_cmd: [] });
    await none.api.ready;
    assert.equal(none.els["bl-count"].hidden, true);
    const bad = open({ list_blocked_domains_cmd: () => { throw "locked"; } });
    await bad.api.ready;
    assert.equal(bad.els["bl-count"].textContent, "The blocked list could not be loaded.");
});

test("Block trims, sends once on repeated Enter, and clears the field", async () => {
    const run = deferred();
    const { els, api, sent } = open({ block_domain_cmd: () => run.promise });
    await api.ready;
    els["bl-domain"].value = "  x.example ";
    els["bl-domain"].dispatch("keydown", { key: "Enter" });
    els["bl-domain"].dispatch("keydown", { key: "Enter" });
    run.resolve(null);
    await tick();
    assert.equal(sent("block_domain_cmd").length, 1);
    assert.equal(sent("block_domain_cmd")[0][1].domain, "x.example");
    assert.equal(sent("block_domain_cmd")[0][1].reason, null);
    assert.equal(els["bl-domain"].value, "");
    assert.equal(els["bl-status"].textContent, "Blocked x.example");
});

test("a failed Block keeps the text and explains a stopped helper", async () => {
    const { els, api, sent } = open({ block_domain_cmd: () => { throw "helper-unreachable: no pipe"; } });
    await api.ready;
    els["bl-domain"].value = "x.example";
    els["bl-block"].click();
    await tick();
    assert.equal(els["bl-domain"].value, "x.example");
    assert.equal(els["bl-status"].textContent, "Site blocking is off: the privileged helper is not running.");
    assert.equal(sent("helper_status_cmd").length, 2);
});

test("three quick Unblock clicks run one at a time, in click order", async () => {
    const runs = [];
    const { els, api, sent } = open({ unblock_domain_cmd: () => { const d = deferred(); runs.push(d); return d.promise; } });
    await api.ready;
    for (const d of ["b.example", "a.example", "c.example"]) unblock(els, d).click();
    unblock(els, "b.example").click();
    assert.equal(sent("unblock_domain_cmd").length, 1);
    assert.equal(els["bl-block"].disabled, true);
    assert.equal(unblock(els, "c.example").disabled, true);
    for (let i = 0; i < 3; i += 1) { runs[i].resolve(null); await tick(); }
    assert.deepEqual(domainsSent(sent), ["b.example", "a.example", "c.example"]);
    assert.equal(els["bl-block"].disabled, false);
});

test("one failed Unblock does not stop the rest, and its message stays", async () => {
    const { els, api, sent } = open({ unblock_domain_cmd: ({ domain }) => { if (domain === "a.example") throw "denied"; } });
    await api.ready;
    unblock(els, "a.example").click();
    unblock(els, "b.example").click();
    await tick();
    assert.deepEqual(domainsSent(sent), ["a.example", "b.example"]);
    assert.equal(els["bl-status"].textContent, "Failed to unblock a.example: denied");
});

test("an unreachable helper drops the queued Unblocks and frees their buttons", async () => {
    const { els, api, sent } = open({ unblock_domain_cmd: () => { throw "helper-unreachable: gone"; } });
    await api.ready;
    unblock(els, "a.example").click();
    unblock(els, "b.example").click();
    await tick();
    assert.deepEqual(domainsSent(sent), ["a.example"]);
    assert.equal(unblock(els, "b.example").disabled, false);
});

test("focus moves to the next free Unblock, then the field", async () => {
    const run = deferred();
    const { doc, els, api } = open({ unblock_domain_cmd: () => run.promise, list_blocked_domains_cmd: ["a.example", "b.example"] });
    await api.ready;
    unblock(els, "a.example").click();
    assert.equal(doc.activeElement, unblock(els, "b.example"));
    unblock(els, "b.example").click();
    assert.equal(doc.activeElement, els["bl-domain"]);
});

test("a domain with markup in it is shown as text", async () => {
    const { els, api } = open({ list_blocked_domains_cmd: ["<b>x</b>"] });
    await api.ready;
    assert.deepEqual(rows(els), ["<b>x</b>"]);
});

test("a failed Unblock frees its button even when the list cannot be reloaded", async () => {
    let lists = 0;
    const { els, api } = open({
        list_blocked_domains_cmd: () => { if (lists++ > 0) throw "locked"; return ["a.example"]; },
        unblock_domain_cmd: () => { throw "denied"; },
    });
    await api.ready;
    unblock(els, "a.example").click();
    await tick();
    assert.equal(unblock(els, "a.example").disabled, false);
});

test("unblocking one domain leaves the other rows' buttons in place", async () => {
    let list = ["a.example", "b.example", "c.example"];
    const { els, api } = open({
        list_blocked_domains_cmd: () => [...list],
        unblock_domain_cmd: ({ domain }) => { list = list.filter(d => d !== domain); },
    });
    await api.ready;
    const [b, c] = [unblock(els, "b.example"), unblock(els, "c.example")];
    unblock(els, "a.example").click();
    await tick();
    // A press that started on b or c can still finish as a click.
    assert.deepEqual(rows(els), ["b.example", "c.example"]);
    assert.equal(unblock(els, "b.example"), b);
    assert.equal(unblock(els, "c.example"), c);
});

// --- selecting several domains and unblocking them together ---

const box = (els, domain) => els["bl-list"].querySelectorAll("input").find(b => b.getAttribute("aria-label") === `Select ${domain}`);
const pick = (els, domain, on = true) => { const b = box(els, domain); b.checked = on; b.dispatch("change"); };

test("selected domains are counted, and Unblock selected sends them in list order", async () => {
    const { els, api, sent } = open();
    await api.ready;
    assert.equal(els["bl-unblock-selected"].hidden, true);
    pick(els, "c.example");
    pick(els, "a.example");
    assert.equal(els["bl-unblock-selected"].hidden, false);
    assert.equal(els["bl-unblock-selected"].textContent, "Unblock selected, 2");
    els["bl-unblock-selected"].click();
    await tick();
    assert.deepEqual(domainsSent(sent), ["a.example", "c.example"]);
    assert.equal(els["bl-unblock-selected"].hidden, true);
});

test("Select all picks every domain, and clearing it picks none", async () => {
    const { els, api } = open();
    await api.ready;
    els["bl-all"].checked = true;
    els["bl-all"].dispatch("change");
    assert.equal(els["bl-unblock-selected"].textContent, "Unblock selected, 3");
    assert.ok(["a.example", "b.example", "c.example"].every(d => box(els, d).checked));
    els["bl-all"].checked = false;
    els["bl-all"].dispatch("change");
    assert.equal(els["bl-unblock-selected"].hidden, true);
    assert.ok(["a.example", "b.example", "c.example"].every(d => !box(els, d).checked));
});

test("a ticked box is kept across a reload, and a domain that left the list is dropped", async () => {
    let list = ["a.example", "b.example", "c.example"];
    const { els, api } = open({
        list_blocked_domains_cmd: () => [...list],
        unblock_domain_cmd: ({ domain }) => { list = list.filter(d => d !== domain); },
    });
    await api.ready;
    pick(els, "b.example");
    pick(els, "c.example");
    unblock(els, "c.example").click();
    await tick();
    assert.equal(box(els, "b.example").checked, true);
    assert.equal(els["bl-unblock-selected"].textContent, "Unblock selected, 1");
});

test("a domain that is waiting to be unblocked cannot be ticked again", async () => {
    const { els, api } = open({ unblock_domain_cmd: () => deferred().promise });
    await api.ready;
    unblock(els, "a.example").click();
    assert.equal(box(els, "a.example").disabled, true);
    els["bl-all"].checked = true;
    els["bl-all"].dispatch("change");
    assert.equal(els["bl-unblock-selected"].textContent, "Unblock selected, 2");
});

test("each checkbox sits in a label that gives it a 36px hit area, and Select all hides with its label", async () => {
    const { els, api } = open();
    await api.ready;
    for (const d of ["a.example", "b.example", "c.example"]) {
        assert.equal(box(els, d).parentNode.className, "hit");
    }
    assert.equal(els["bl-all-hit"].hidden, false);
    const none = open({ list_blocked_domains_cmd: [] });
    await none.api.ready;
    assert.equal(none.els["bl-all-hit"].hidden, true);
});
