// The narrow panel's state (desktop/src/panel.js) on the fake document, with a
// fake matchMedia so a test can cross the 860px line.

import test from "node:test";
import assert from "node:assert/strict";
import { load, viewPage } from "./views-page.js";

const context = load("panel.js");

function open({ narrow = true } = {}) {
    const { doc, els } = viewPage({ "sc-targets": "div", "sc-side": "div", "sc-scrim": "div", outside: "button" });
    els["sc-targets"].setAttribute("aria-label", "What this scan checks");
    els["sc-scrim"].hidden = true;
    for (const name of ["Downloads", "Desktop"]) {
        const b = doc.createElement("button");
        b.textContent = name;
        els["sc-side"].append(b);
    }
    els["sc-targets"].bottom = 100;
    const media = {
        matches: narrow, listeners: [], query: null,
        addEventListener(type, fn) { this.listeners.push(fn); },
        set(value) { this.matches = value; this.listeners.forEach(fn => fn()); },
    };
    const changes = [];
    const panel = context.Panel.start({
        doc, matchMedia: query => { media.query = query; return media; }, onChange: value => changes.push(value),
    });
    const keys = els["sc-side"].querySelectorAll("button");
    return { doc, els, media, panel, changes, keys };
}
const bar = o => o.els["sc-targets"];
const shown = o => o.els["sc-side"].classList.contains("shown");

test("it asks for the same width the stylesheet uses", () => {
    assert.equal(open().media.query, "(max-width: 859.98px)");
});

test("below 860px the bar is a button that controls the panel, named by its content", () => {
    const o = open();
    assert.equal(bar(o).getAttribute("role"), "button");
    assert.equal(bar(o).getAttribute("tabindex"), "0");
    assert.equal(bar(o).getAttribute("aria-controls"), "sc-side");
    assert.equal(bar(o).getAttribute("aria-expanded"), "false");
    assert.equal(bar(o).getAttribute("aria-label"), null);
});

test("at 860px and wider the bar gets none of that, and a click opens nothing", () => {
    const o = open({ narrow: false });
    for (const name of ["role", "tabindex", "aria-controls", "aria-expanded"]) assert.equal(bar(o).getAttribute(name), null);
    bar(o).click();
    assert.equal(shown(o), false);
});

test("a click opens the panel, shows the scrim, puts it under the bar and moves focus inside", () => {
    const o = open();
    bar(o).click();
    assert.equal(shown(o), true);
    assert.equal(o.els["sc-scrim"].hidden, false);
    assert.equal(bar(o).getAttribute("aria-expanded"), "true");
    assert.equal(o.doc.activeElement, o.keys[0]);
    assert.equal(o.doc.documentElement.style.props["--panel-top"], "108px");
    assert.deepEqual(o.changes, [true]);
});

test("Enter and Space open it, a second press closes it, and focus returns to the bar", () => {
    for (const key of ["Enter", " "]) {
        const o = open();
        const first = bar(o).dispatch("keydown", { key });
        assert.equal(shown(o), true, key);
        assert.equal(first.defaultPrevented, true);
        bar(o).dispatch("keydown", { key });
        assert.equal(shown(o), false);
        assert.equal(o.doc.activeElement, bar(o));
    }
});

test("Escape closes it and returns focus to the bar; Escape while closed does nothing", () => {
    const o = open();
    o.doc.dispatch("keydown", { key: "Escape" });
    assert.deepEqual(o.changes, []);
    bar(o).click();
    o.doc.dispatch("keydown", { key: "Escape" });
    assert.equal(shown(o), false);
    assert.equal(o.els["sc-scrim"].hidden, true);
    assert.equal(o.doc.activeElement, bar(o));
});

test("a click on the scrim closes it", () => {
    const o = open();
    bar(o).click();
    o.els["sc-scrim"].click();
    assert.equal(shown(o), false);
    assert.equal(o.doc.activeElement, bar(o));
});

test("focus moving inside the panel keeps it open; focus going elsewhere closes it and is left where it went", () => {
    const o = open();
    bar(o).click();
    o.keys[1].focus();
    assert.equal(shown(o), true);
    o.keys[0].dispatch("focusout", { relatedTarget: null }); // a redraw or the window losing focus
    assert.equal(shown(o), true);
    o.els.outside.focus();
    assert.equal(shown(o), false);
    assert.equal(o.doc.activeElement, o.els.outside);
});

test("crossing 860px closes the panel and adds or removes the bar's button attributes", () => {
    const o = open();
    bar(o).click();
    o.media.set(false);
    assert.equal(shown(o), false);
    assert.equal(bar(o).getAttribute("role"), null);
    o.media.set(true);
    assert.equal(bar(o).getAttribute("role"), "button");
    assert.equal(bar(o).getAttribute("aria-expanded"), "false");
});

test("close() and isOpen() can be called from outside, and closing twice says nothing twice", () => {
    const o = open();
    o.panel.open();
    assert.equal(o.panel.isOpen(), true);
    o.panel.close(false);
    o.panel.close(false);
    assert.equal(o.panel.isOpen(), false);
    assert.deepEqual(o.changes, [true, false]);
});
