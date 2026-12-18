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

test("listeners run in order with the event, and click dispatches a click", () => {
    const doc = createDocument();
    const el = doc.createElement("button");
    const seen = [];
    el.addEventListener("click", e => seen.push(["first", e.type, e.target === el]));
    el.addEventListener("click", () => seen.push(["second"]));
    el.click();
    el.dispatch("keydown", { key: "ArrowRight" });
    assert.deepEqual(seen, [["first", "click", true], ["second"]]);
    let key = "";
    el.addEventListener("keydown", e => { key = e.key; });
    el.dispatch("keydown", { key: "ArrowRight" });
    assert.equal(key, "ArrowRight");
});

test("elements are found by id, class, attribute and tag, in document order", () => {
    const doc = createDocument();
    const list = doc.createElement("ul");
    list.id = "list";
    for (const [name, cls] of [["a", "row open"], ["b", "row"]]) {
        const li = doc.createElement("li");
        li.className = cls;
        li.setAttribute("data-key", name);
        list.append(li);
    }
    doc.body.append(list);
    assert.equal(doc.getElementById("list"), list);
    assert.equal(doc.getElementById("missing"), null);
    assert.equal(list.querySelectorAll(".row").length, 2);
    assert.equal(list.querySelector(".open").getAttribute("data-key"), "a");
    assert.equal(list.querySelector('[data-key="b"]').className, "row");
    assert.equal(doc.querySelectorAll("li").length, 2);
    assert.equal(list.querySelector("[data-key]").getAttribute("data-key"), "a");
});

test("focus is remembered on the document", () => {
    const doc = createDocument();
    const el = doc.createElement("button");
    el.focus();
    assert.equal(doc.activeElement, el);
});

test("an element in a namespace (an SVG icon) is made like any other", () => {
    const doc = createDocument();
    const svg = doc.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.append(doc.createElementNS("http://www.w3.org/2000/svg", "path"));
    assert.equal(svg.tagName, "svg");
    assert.equal(svg.children[0].tagName, "path");
    assert.equal(svg.getAttribute("viewBox"), "0 0 24 24");
});

test("focusing another element tells the old one, with the new one as relatedTarget", () => {
    const doc = createDocument();
    const [a, b] = ["a", "b"].map(t => doc.createElement(t));
    doc.body.append(a, b);
    const seen = [];
    a.addEventListener("focusout", e => seen.push(e.relatedTarget));
    a.focus();
    b.focus();
    assert.deepEqual(seen, [b]);
});

test("contains is true for the element and its descendants only, and the document takes events", () => {
    const doc = createDocument();
    const a = doc.createElement("div");
    const b = doc.createElement("span");
    const c = doc.createElement("p");
    a.append(b);
    doc.body.append(a, c);
    assert.ok(a.contains(a) && a.contains(b));
    assert.ok(!a.contains(c));
    let key = null;
    doc.addEventListener("keydown", e => { key = e.key; });
    doc.dispatch("keydown", { key: "Escape" });
    assert.equal(key, "Escape");
});

test("focusout reaches the listeners of the element's parents", () => {
    const doc = createDocument();
    const parent = doc.createElement("div");
    const child = doc.createElement("button");
    parent.append(child);
    doc.body.append(parent);
    let heard = 0;
    parent.addEventListener("focusout", () => { heard += 1; });
    child.dispatch("focusout", { relatedTarget: null });
    assert.equal(heard, 1);
});
