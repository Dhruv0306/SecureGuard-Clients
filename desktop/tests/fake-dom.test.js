// Checks the small fake document (desktop/tests/fake-dom.js) for what the Scan
// screen tests use of it, so those tests can be trusted.

import test from "node:test";
import assert from "node:assert/strict";
import { createDocument } from "./fake-dom.js";

test("elements nest, and textContent joins the text of everything inside", () => {
    const doc = createDocument();
    const p = doc.createElement("p");
    const b = doc.createElement("b");
    b.textContent = "two";
    p.append("one ", b, " three");
    assert.equal(p.textContent, "one two three");
    assert.equal(p.children.length, 1);
    assert.equal(b.parentNode, p);
});

test("setting textContent replaces what was inside, and replaceChildren with nothing empties", () => {
    const doc = createDocument();
    const p = doc.createElement("p");
    p.append(doc.createElement("i"), "x");
    p.textContent = "plain";
    assert.equal(p.children.length, 0);
    assert.equal(p.textContent, "plain");
    p.replaceChildren();
    assert.equal(p.textContent, "");
    p.replaceChildren(doc.createElement("span"), doc.createElement("span"));
    assert.equal(p.children.length, 2);
});

test("an element moves instead of being in two places", () => {
    const doc = createDocument();
    const a = doc.createElement("div");
    const b = doc.createElement("div");
    const x = doc.createElement("span");
    a.append(x);
    b.append(x);
    assert.equal(a.children.length, 0);
    assert.equal(b.children[0], x);
    x.remove();
    assert.equal(b.children.length, 0);
});

test("text with markup in it stays text, and innerHTML cannot be used", () => {
    const doc = createDocument();
    const p = doc.createElement("p");
    p.textContent = "<img src=x onerror=alert(1)> & more";
    assert.equal(p.textContent, "<img src=x onerror=alert(1)> & more");
    assert.equal(p.children.length, 0);
    assert.throws(() => { p.innerHTML = "<b>x</b>"; }, /innerHTML/);
    assert.throws(() => p.innerHTML, /innerHTML/);
});

test("attributes and the class list behave like the browser's", () => {
    const doc = createDocument();
    const el = doc.createElement("button");
    el.setAttribute("aria-checked", true);
    assert.equal(el.getAttribute("aria-checked"), "true");
    assert.equal(el.getAttribute("nope"), null);
    el.removeAttribute("aria-checked");
    assert.equal(el.hasAttribute("aria-checked"), false);
    el.classList.add("a", "b");
    el.classList.add("a");
    assert.equal(el.className, "a b");
    assert.equal(el.classList.toggle("b"), false);
    assert.equal(el.classList.toggle("c", true), true);
    assert.equal(el.classList.contains("c"), true);
    el.classList.remove("a");
    assert.equal(el.className, "c");
});
