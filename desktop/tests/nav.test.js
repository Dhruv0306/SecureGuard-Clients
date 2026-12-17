// Checks view switching (desktop/src/nav.js) with small stand-ins for the
// document, so no browser or DOM library is needed. The scripts are loaded the
// way the page loads them (scan-view.js, view-model.js, then nav.js).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const context = {};
context.window = context;
for (const file of ["scan-view.js", "view-model.js", "nav.js"]) {
    vm.runInNewContext(fs.readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8"), context);
}
const Nav = context.Nav;

function element(attrs) {
    const el = {
        hidden: false,
        attrs: { ...attrs },
        getAttribute: name => (name in el.attrs ? el.attrs[name] : null),
        setAttribute: (name, value) => { el.attrs[name] = String(value); },
        removeAttribute: name => { delete el.attrs[name]; },
    };
    return el;
}

function page(views = ["scan", "history", "blocking", "signatures"]) {
    const sections = views.map(v => element({ "data-view": v }));
    const links = views.map(v => element({ "data-nav": v }));
    const only = [element({ "data-view-only": "scan" }), element({ "data-view-only": "scan" }), element({ "data-view-only": "history" })];
    const doc = {
        querySelectorAll: selector => (
            selector === "[data-view]" ? sections : selector === "[data-nav]" ? links : selector === "[data-view-only]" ? only : []
        ),
    };
    return { doc, sections, links, only };
}

const shown = p => p.sections.filter(s => !s.hidden).map(s => s.attrs["data-view"]);
const marked = p => p.links.filter(l => l.getAttribute("aria-current") === "page").map(l => l.attrs["data-nav"]);

function fakeWindow(hash, doc) {
    const listeners = {};
    return {
        document: doc,
        location: { hash },
        addEventListener: (type, fn) => { (listeners[type] ||= []).push(fn); },
        fire: type => (listeners[type] || []).forEach(fn => fn()),
    };
}

test("only the requested view is shown and its link is marked as the current page", () => {
    const p = page();
    Nav.applyView(p.doc, "history");
    assert.deepEqual(shown(p), ["history"]);
    assert.deepEqual(marked(p), ["history"]);
});

test("switching removes the mark from the view that was current", () => {
    const p = page();
    Nav.applyView(p.doc, "scan");
    Nav.applyView(p.doc, "signatures");
    assert.deepEqual(shown(p), ["signatures"]);
    assert.deepEqual(marked(p), ["signatures"]);
});

test("the page starts on the view in the hash, or on Scan when there is none or it is unknown", () => {
    for (const [hash, want] of [["#blocking", "blocking"], ["", "scan"], ["#nope", "scan"], ["#HISTORY", "history"]]) {
        const p = page();
        Nav.start(fakeWindow(hash, p.doc));
        assert.deepEqual(shown(p), [want], hash);
        assert.deepEqual(marked(p), [want], hash);
    }
});

test("a change of the hash switches the view", () => {
    const p = page();
    const win = fakeWindow("#scan", p.doc);
    Nav.start(win);
    win.location.hash = "#history";
    win.fire("hashchange");
    assert.deepEqual(shown(p), ["history"]);
    win.location.hash = "#signatures";
    win.fire("hashchange");
    assert.deepEqual(shown(p), ["signatures"]);
    assert.deepEqual(marked(p), ["signatures"]);
});

test("a page with a view or a link missing does not throw", () => {
    const p = page(["scan", "history"]);
    assert.doesNotThrow(() => Nav.applyView(p.doc, "blocking"));
    assert.deepEqual(shown(p), [], "no view matches, none is shown");
    assert.doesNotThrow(() => Nav.applyView({ querySelectorAll: () => [] }, "scan"));
});

test("an element marked for one view is shown only while that view is showing", () => {
    const p = page();
    Nav.applyView(p.doc, "scan");
    assert.deepEqual(p.only.map(e => e.hidden), [false, false, true]);
    Nav.applyView(p.doc, "history");
    assert.deepEqual(p.only.map(e => e.hidden), [true, true, false]);
    Nav.applyView(p.doc, "signatures");
    assert.deepEqual(p.only.map(e => e.hidden), [true, true, true]);
});
