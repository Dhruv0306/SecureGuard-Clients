// A very small stand-in for the browser's document, just enough to test code
// that builds and changes elements (the Scan screen drawing). Not a test file:
// the CI glob only picks up *.test.js. It never parses markup: setting
// `innerHTML` throws, so a draw function that used it would fail its test,
// which is how the page keeps engine and file system text out of markup.

class FakeElement {
    constructor(tag, doc) {
        this.tagName = String(tag).toLowerCase();
        this.ownerDocument = doc;
        this.attrs = {};
        this.childNodes = [];
        this.parentNode = null;
        this.listeners = {};
        this.hidden = false;
        this.disabled = false;
        this.checked = false;
        this.value = "";
        const element = this;
        this.classList = {
            add: (...names) => element._classes([...element._classes(), ...names]),
            remove: (...names) => element._classes(element._classes().filter(n => !names.includes(n))),
            toggle: (name, force) => {
                const has = element._classes().includes(name);
                const want = force === undefined ? !has : Boolean(force);
                if (want && !has) element.classList.add(name);
                if (!want && has) element.classList.remove(name);
                return want;
            },
            contains: name => element._classes().includes(name),
        };
    }

    _classes(next) {
        if (next) {
            this.attrs.class = [...new Set(next)].join(" ");
            return next;
        }
        return (this.attrs.class || "").split(/\s+/).filter(Boolean);
    }

    get children() { return this.childNodes.filter(n => n instanceof FakeElement); }
    get id() { return this.attrs.id || ""; }
    set id(value) { this.attrs.id = String(value); }
    get className() { return this.attrs.class || ""; }
    set className(value) { this.attrs.class = String(value); }
    get innerHTML() { throw new Error("innerHTML is not available: set text with textContent"); }
    set innerHTML(_) { throw new Error("innerHTML must not be used: build elements and set textContent"); }

    get textContent() {
        return this.childNodes.map(n => (n instanceof FakeElement ? n.textContent : n.text)).join("");
    }

    set textContent(value) {
        this.replaceChildren(String(value));
    }

    _adopt(node) {
        const child = typeof node === "string" ? { text: node, parentNode: this } : node;
        if (child instanceof FakeElement) {
            if (child.parentNode) child.parentNode.childNodes = child.parentNode.childNodes.filter(n => n !== child);
            child.parentNode = this;
        }
        return child;
    }

    append(...nodes) { nodes.forEach(n => this.childNodes.push(this._adopt(n))); }
    appendChild(node) { this.append(node); return node; }
    replaceChildren(...nodes) { this.childNodes = []; this.append(...nodes.filter(n => n !== ""));  }
    remove() { if (this.parentNode) this.parentNode.childNodes = this.parentNode.childNodes.filter(n => n !== this); this.parentNode = null; }

    setAttribute(name, value) { this.attrs[name] = String(value); }
    getAttribute(name) { return name in this.attrs ? this.attrs[name] : null; }
    removeAttribute(name) { delete this.attrs[name]; }
    hasAttribute(name) { return name in this.attrs; }

    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }

    dispatch(type, init = {}) {
        const event = { type, target: this, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...init };
        (this.listeners[type] || []).forEach(fn => fn(event));
        // focusout bubbles in a browser (the panel listens on a parent).
        if (type === "focusout" && this.parentNode && this.parentNode.dispatch) {
            (this.parentNode.listeners[type] || []).forEach(fn => fn(event));
            for (let up = this.parentNode.parentNode; up && up.listeners; up = up.parentNode) {
                (up.listeners[type] || []).forEach(fn => fn(event));
            }
        }
        return event;
    }

    click() { return this.dispatch("click"); }
    focus() {
        const previous = this.ownerDocument.activeElement;
        this.ownerDocument.activeElement = this;
        if (previous && previous !== this) previous.dispatch("focusout", { relatedTarget: this });
    }

    contains(node) {
        for (let n = node; n; n = n.parentNode) if (n === this) return true;
        return false;
    }

    getBoundingClientRect() { return { bottom: this.bottom || 0 }; }

    _matches(selector) {
        const id = selector.match(/^#(.+)$/);
        if (id) return this.attrs.id === id[1];
        const cls = selector.match(/^\.(.+)$/);
        if (cls) return this._classes().includes(cls[1]);
        const attr = selector.match(/^\[([^=\]]+)(?:="([^"]*)")?\]$/);
        if (attr) return attr[2] === undefined ? attr[1] in this.attrs : this.attrs[attr[1]] === attr[2];
        return this.tagName === selector.toLowerCase();
    }

    querySelectorAll(selector) {
        const found = [];
        const walk = el => el.children.forEach(child => {
            if (child._matches(selector)) found.push(child);
            walk(child);
        });
        walk(this);
        return found;
    }

    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}

export function createDocument() {
    const doc = { activeElement: null };
    doc.createElement = tag => new FakeElement(tag, doc);
    doc.createElementNS = (_namespace, tag) => doc.createElement(tag);
    doc.body = doc.createElement("body");
    doc.documentElement = doc.createElement("html");
    doc.documentElement.style = { props: {}, setProperty(name, value) { this.props[name] = value; } };
    doc.listeners = {};
    doc.addEventListener = (type, fn) => (doc.listeners[type] ||= []).push(fn);
    doc.dispatch = (type, init = {}) => {
        const event = { type, target: doc, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...init };
        (doc.listeners[type] || []).forEach(fn => fn(event));
        return event;
    };
    doc.getElementById = id => doc.body.querySelector(`#${id}`);
    doc.querySelector = selector => doc.body.querySelector(selector);
    doc.querySelectorAll = selector => doc.body.querySelectorAll(selector);
    return doc;
}
