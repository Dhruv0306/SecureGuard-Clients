// Checks the page against the script that drives it, as plain text: no DOM
// library, no browser. It keeps a move of markup from breaking main.js
// (an element it reads by id going missing makes the whole script throw).
// Run with `node --test "desktop/tests/**/*.test.js"`.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const read = name => fs.readFileSync(new URL(`../src/${name}`, import.meta.url), "utf8");
const page = read("index.html");
const main = read("main.js");

const idsIn = html => [...html.matchAll(/\sid="([^"]+)"/g)].map(m => m[1]);

// Only the scripts the page loads: a new script may exist before its markup.
const loaded = [...page.matchAll(/<script\s+src="([^"]+)"/g)].map(m => m[1]);

test("every element a loaded script looks up by id is in the page exactly once", () => {
    const wanted = loaded.flatMap(file => [...read(file).matchAll(/getElementById\("([^"]+)"\)/g)].map(m => m[1]));
    assert.ok(wanted.length > 0, "no script looks up an id: has the lookup style changed?");
    const present = idsIn(page);
    for (const id of new Set(wanted)) {
        const times = present.filter(p => p === id).length;
        assert.equal(times, 1, `#${id} appears ${times} times in index.html`);
    }
});

test("no id is used twice in the page", () => {
    const present = idsIn(page);
    const repeated = present.filter((id, i) => present.indexOf(id) !== i);
    assert.deepEqual(repeated, []);
});

test("scan-view.js is loaded before main.js, which reads window.ScanView", () => {
    const scripts = [...page.matchAll(/<script\s+src="([^"]+)"/g)].map(m => m[1]);
    assert.ok(scripts.includes("scan-view.js") && scripts.includes("main.js"));
    assert.ok(scripts.indexOf("scan-view.js") < scripts.indexOf("main.js"));
});

test("shell.css uses only colours defined in tokens.css and has no colour of its own", () => {
    const shell = read("shell.css").replace(/\/\*[\s\S]*?\*\//g, "");
    const tokens = read("tokens.css");
    const defined = new Set([...tokens.matchAll(/--([a-z-]+)\s*:/g)].map(m => m[1]));
    const used = [...shell.matchAll(/var\(--([a-z-]+)/g)].map(m => m[1]);
    assert.ok(used.length > 20, "shell.css uses few tokens");
    const layout = new Set(["panel-top"]); // a length that panel.js sets, not a colour
    for (const name of new Set(used)) {
        assert.ok(defined.has(name) || layout.has(name), `--${name} is not defined in tokens.css`);
    }
    assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(shell), "shell.css has a hex colour");
    assert.ok(!/\b(?:rgb|hsl|oklch)a?\(/.test(shell), "shell.css has a colour function");
});

test("shell.css sets no font size in pixels", () => {
    const shell = read("shell.css").replace(/\/\*[\s\S]*?\*\//g, "");
    const fontSizes = [...shell.matchAll(/font(?:-size)?\s*:[^;]*;/g)].map(m => m[0]);
    for (const decl of fontSizes) {
        assert.ok(!/\d\s*px/.test(decl), `pixel font size: ${decl}`);
    }
});

const VIEWS = ["scan", "history", "blocking", "signatures"];
const navLinks = () => [...page.matchAll(/<a\s+href="#([a-z]+)"\s+data-nav="([a-z]+)"/g)].map(m => ({ href: m[1], nav: m[2] }));

test("the sidebar has one link for each of the four views, each pointing at its own hash", () => {
    const links = navLinks();
    assert.deepEqual(links.map(l => l.nav), VIEWS);
    for (const l of links) {
        assert.equal(l.href, l.nav, `link ${l.nav} points at #${l.href}`);
    }
});

test("every view in the page has a link, and the Scan view is there once", () => {
    const views = [...page.matchAll(/<section\s+data-view="([a-z]+)"/g)].map(m => m[1]);
    assert.equal(views.filter(v => v === "scan").length, 1);
    for (const v of views) {
        assert.ok(VIEWS.includes(v), `unknown view ${v}`);
    }
    assert.equal(new Set(views).size, views.length, "a view appears twice");
});

test("the scripts load in the order they depend on each other, and main.js starts the navigation", () => {
    const scripts = [...page.matchAll(/<script\s+src="([^"]+)"/g)].map(m => m[1]);
    assert.deepEqual(scripts, ["icons.js", "scan-view.js", "view-model.js", "nav.js", "scan-state.js", "scan-screen.js", "panel.js", "scan-controller.js", "history-page.js", "signatures-page.js", "blocking-page.js", "main.js"]);
    assert.match(main, /Nav\.start\(window\)/);
    assert.match(main, /ScanController\.start\(/);
});

// The text of the <section data-view="name"> element, with its nested sections.
function viewBlock(name) {
    const start = page.indexOf(`<section data-view="${name}"`);
    assert.ok(start !== -1, `no ${name} view`);
    let depth = 0;
    for (const m of page.slice(start).matchAll(/<section\b|<\/section>/g)) {
        depth += m[0] === "</section>" ? -1 : 1;
        if (depth === 0) return page.slice(start, start + m.index + m[0].length);
    }
    throw new Error(`the ${name} view is not closed`);
}

test("the Signatures view holds Sync and the key controls, with live status lines", () => {
    const block = viewBlock("signatures");
    const ids = idsIn(block);
    for (const id of ["sg-lead", "sg-sync", "sg-result", "sg-key", "sg-save", "sg-remove", "sg-key-status"]) {
        assert.ok(ids.includes(id), `#${id} is not in the Signatures view`);
    }
    assert.match(block, /<h1>Signatures\.<\/h1>/);
    assert.match(block, /id="sg-key"[^>]*aria-label="abuse\.ch Auth-Key"/);
    assert.equal([...block.matchAll(/role="status"/g)].length, 2);
    for (const name of ["btn2", "lk", "msg", "key-title"]) {
        assert.ok(new RegExp(`\\.${name}(?![\\w-])`).test(read("shell.css")), `no rule for .${name}`);
    }
});

test("the History view has its heading, the honest sentence, a status line and the list", () => {
    const block = viewBlock("history");
    assert.match(block, /<h1>Recent files\.<\/h1>/);
    assert.match(block, /Folder scans save only the files they flag\./);
    assert.match(block, /<p id="hv-note"[^>]*role="status"/);
    assert.match(block, /<ul id="hv-list"/);
    assert.match(read("shell.css"), /\.hist\s*\{/);
});

test("no source file of the page contains an em dash or an en dash", () => {
    for (const file of fs.readdirSync(new URL("../src", import.meta.url)).filter(f => /\.(js|html|css)$/.test(f))) {
        assert.ok(!/[\u2013\u2014]/.test(read(file)), `${file} contains a dash`);
    }
});

test("the Site blocking view holds the status, the domain form, the list and the note", () => {
    const block = viewBlock("blocking");
    const ids = idsIn(block);
    for (const id of ["bl-lead", "bl-enable", "bl-status", "bl-domain", "bl-block", "bl-count", "bl-list", "bl-all-hit", "bl-all", "bl-unblock-selected"]) {
        assert.ok(ids.includes(id), `#${id} is not in the Site blocking view`);
    }
    assert.match(block, /<h1>Site blocking\.<\/h1>/);
    assert.match(block, /only process that writes the hosts file\./);
    assert.match(block, /id="bl-status"[^>]*role="status"/);
    for (const name of ["domain", "dname", "foot", "listhead", "hit"]) {
        assert.ok(new RegExp(`\\.${name}(?![\\w-])`).test(read("shell.css")), `no rule for .${name}`);
    }
});

test("main.js only starts things: its one job with the commands is closing during a scan", () => {
    const calls = [...main.matchAll(/invoke\("([a-z_]+)"/g)].map(m => m[1]);
    assert.deepEqual(calls, ["cancel_scan_cmd", "exit_app_cmd"]);
    assert.ok(!/innerHTML|getElementById/.test(main));
});

test("every view the sidebar links to exists in the page", () => {
    for (const { nav } of navLinks()) {
        assert.ok(page.includes(`<section data-view="${nav}"`), `no ${nav} view`);
    }
});

test("the page links tokens.css then shell.css, and the old stylesheet is gone", () => {
    const sheets = [...page.matchAll(/<link\s+rel="stylesheet"\s+href="([^"]+)"/g)].map(m => m[1]);
    assert.deepEqual(sheets, ["tokens.css", "shell.css"]);
    assert.ok(!fs.existsSync(new URL("../src/style.css", import.meta.url)), "style.css is still there");
});

test("no escape sequence is written out as text in the page", () => {
    assert.ok(!/\\u[0-9a-fA-F]{4}/.test(page), "a literal \\u escape is in index.html");
});

// --- the new Scan screen's markup ---

const SCAN_IDS = ["sc-mode", "sc-targets", "sc-go", "sc-side", "sc-headline", "sc-lines", "sc-banner", "sc-progress",
    "sc-chips", "sc-list", "sc-detail"];

test("the new Scan screen's containers are each in the page once", () => {
    const present = idsIn(page);
    for (const id of SCAN_IDS) {
        assert.equal(present.filter(p => p === id).length, 1, `#${id}`);
    }
});

test("the toolbar controls and the sidebar block are each marked for the Scan view only", () => {
    for (const id of ["sc-mode", "sc-targets", "sc-go", "sc-side"]) {
        const tag = page.match(new RegExp(`<[a-z]+[^>]*\\sid="${id}"[^>]*>`));
        assert.ok(tag, `#${id} is missing`);
        assert.match(tag[0], /data-view-only="scan"/, `#${id} is not marked for the Scan view`);
    }
});

test("the mode switch is a radio group of Quick, Full and Custom with names", () => {
    const group = page.match(/<div[^>]*id="sc-mode"[^>]*>/)[0];
    assert.match(group, /role="radiogroup"/);
    assert.match(group, /aria-label="[^"]+"/);
    const buttons = [...page.matchAll(/<button[^>]*data-mode="([a-z]+)"[^>]*>([^<]*)<\/button>/g)];
    assert.deepEqual(buttons.map(b => b[1]), ["quick", "full", "custom"]);
    assert.deepEqual(buttons.map(b => b[2].trim()), ["Quick", "Full", "Custom"]);
    for (const b of buttons) {
        assert.match(b[0], /role="radio"/);
        assert.match(b[0], /aria-checked="(true|false)"/);
    }
});

test("the result list is a list, and the sentence is announced politely", () => {
    assert.match(page, /<ul[^>]*id="sc-list"/);
    assert.match(page, /id="sc-lines"[^>]*aria-live="polite"|aria-live="polite"[^>]*id="sc-lines"/);
    assert.match(page, /<h1[^>]*id="sc-headline"/);
});

test("shell.css has a rule for every class the Scan screen draws", () => {
    const shell = read("shell.css");
    const drawn = ["seg", "on", "off", "targets", "t", "go", "cancel", "side-block", "side-title", "pl", "ro", "n", "hint", "cb",
        "rm", "add", "opt", "lnk", "locked", "sub", "chips", "chip", "bar", "row", "row-head", "main", "name", "reason", "place",
        "score", "sr", "bad", "sus", "ok", "open", "k", "v", "lead", "verd", "word", "s", "why-title", "why-l", "det"];
    for (const name of drawn) {
        assert.ok(new RegExp(`\\.${name}(?![\\w-])`).test(shell), `no rule for .${name}`);
    }
});

test("the old Scan controls and results are gone from the page, and main.js no longer looks for them", () => {
    const old = ["scan-folder-btn", "recursive-checkbox", "quick-scan-btn", "full-scan-btn", "cancel-scan-btn", "scan-progress",
        "progress-text", "progress-dir", "scan-banner", "scan-summary", "summary-text", "skipped-text", "scan-results", "no-findings",
        "malicious-heading", "malicious-list", "suspicious-group", "suspicious-summary", "suspicious-list", "pick-file-btn",
        "picked-file", "verdict-panel", "verdict-badge", "verdict-details", "folder-scan-section", "scan-section"];
    const present = idsIn(page);
    for (const id of old) {
        assert.ok(!present.includes(id), `#${id} is still in the page`);
        assert.ok(!main.includes(`"${id}"`), `main.js still looks up #${id}`);
    }
});

test("the sidebar's Add a folder and the check-a-file links are in the accent colour even though they are buttons", () => {
    const shell = read("shell.css");
    // A rule for `button.pl` (specificity 0,1,1) would otherwise beat `.add` (0,1,0).
    assert.match(shell, /button\.add[^{]*\{[^}]*color:\s*var\(--accent\)/);
    assert.match(shell, /button\.lnk[^{]*\{[^}]*color:\s*var\(--accent\)/);
    assert.match(shell, /button\.rm[^{]*\{[^}]*color:\s*var\(--muted\)/, "the remove buttons are muted");
});

test("a hint in the sidebar lines up with the titles and rows around it", () => {
    assert.match(read("shell.css"), /\.side-block \.hint\s*\{[^}]*padding:\s*0 0\.5rem/);
});

test("every control has a 2px accent focus ring, and no rule removes the ring without a replacement", () => {
    const css = read("shell.css");
    assert.match(css, /a:focus-visible[^{]*\{[^}]*outline:\s*2px solid var\(--accent\)/);
    for (const part of ["button:focus-visible", "input:focus-visible", "[tabindex]:focus-visible"]) {
        assert.ok(css.includes(part), `${part} has no ring`);
    }
    assert.ok(!/outline:\s*(none|0)\b/.test(css), "a rule removes the outline");
});

test("the keyboard order follows the page: toolbar, sidebar, navigation, then the views", () => {
    const order = ['id="sc-mode"', 'id="sc-targets"', 'id="sc-go"', 'id="sc-side"', "<nav", '<main class="views"'];
    const at = order.map(part => page.indexOf(part));
    assert.ok(at.every(i => i >= 0), `a part is missing: ${at}`);
    assert.deepEqual(at, [...at].sort((a, b) => a - b));
});

// The smallest height, in rem, that a selector's rules declare (height or min-height).
function declaredHeight(css, selector) {
    let best = 0;
    for (const [, list, body] of css.matchAll(/([^{}@]+)\{([^{}]*)\}/g)) {
        if (!list.split(",").map(s => s.trim()).includes(selector)) continue;
        for (const [, prop, value] of body.matchAll(/(?:^|;|\s)(min-height|height)\s*:\s*([\d.]+)rem/g)) {
            best = Math.max(best, Number(value));
        }
    }
    return best;
}

test("every control a person presses is at least 2.25rem (36px) high", () => {
    const css = read("shell.css");
    const targets = ["button", ".seg button", ".chip", ".rm", "button.lk", ".lnk", ".nav a", ".pl", ".opt", ".row-head", ".hit"];
    for (const selector of targets) {
        assert.ok(declaredHeight(css, selector) >= 2.25, `${selector} declares ${declaredHeight(css, selector)}rem`);
    }
    // These take their height from the base button rule.
    for (const selector of [".go", ".btn2"]) {
        assert.ok(declaredHeight(css, "button") >= 2.25, selector);
    }
});

test("each navigation link has a label that a narrow layout can hide from the eye but not from a screen reader, and a tooltip", () => {
    const links = [...page.matchAll(/<a\s+href="#[a-z]+"[^>]*>[\s\S]*?<\/a>/g)].map(m => m[0]);
    assert.equal(links.length, 4);
    for (const link of links) {
        assert.match(link, /<span class="label">[^<]+<\/span>/, link);
        assert.match(link, /\stitle="[^"]+"/, link);
    }
    assert.match(read("shell.css"), /\.nav \.label/);
});

test("every control in the page markup has a name, apart from the two a script fills in", () => {
    const filled = new Set(["sc-go", "bl-unblock-selected"]);
    for (const [tag] of page.matchAll(/<button[^>]*>[\s\S]*?<\/button>/g)) {
        const id = (tag.match(/\sid="([^"]+)"/) || [])[1];
        const text = tag.replace(/<[^>]*>/g, "").trim();
        assert.ok(filled.has(id) || text !== "" || /aria-label="[^"]+"/.test(tag), `a button has no name: ${tag.slice(0, 60)}`);
    }
    for (const [tag] of page.matchAll(/<input[^>]*>/g)) {
        assert.match(tag, /aria-label="[^"]+"/, `an input has no name: ${tag.slice(0, 60)}`);
    }
});

// --- motion ---

// The text between the braces after `at`, counting nested braces.
function blockAfter(css, at) {
    let depth = 0;
    for (let i = css.indexOf("{", at); i < css.length; i += 1) {
        if (css[i] === "{") depth += 1;
        if (css[i] === "}") depth -= 1;
        if (depth === 0) return css.slice(css.indexOf("{", at) + 1, i);
    }
    return "";
}
const keyframes = css => [...css.matchAll(/@keyframes\s+([\w-]+)/g)].map(m => ({ name: m[1], body: blockAfter(css, m.index) }));
const motionValues = (css, prop) => [...css.matchAll(new RegExp(`(?:^|[;{\\s])${prop}\\s*:\\s*([^;}]+)`, "g"))].map(m => m[1].trim());

test("motion is short, animates only opacity and transform, and never uses transition: all", () => {
    const css = read("shell.css");
    for (const value of motionValues(css, "transition")) {
        assert.ok(!/\ball\b/.test(value), `transition: ${value}`);
        for (const part of value.split(",")) {
            const [property] = part.trim().split(/\s+/);
            assert.ok(["opacity", "transform", "visibility", "none"].includes(property), `transition animates ${property}`);
        }
    }
    for (const value of [...motionValues(css, "transition"), ...motionValues(css, "animation")]) {
        if (/\binfinite\b/.test(value)) continue; // the progress bar loops
        for (const [, ms] of value.matchAll(/(\d+)ms/g)) assert.ok(Number(ms) < 200, `${value} is not under 200ms`);
    }
    for (const frames of keyframes(css)) {
        const props = [...frames.body.matchAll(/([a-z-]+)\s*:/g)].map(m => m[1]);
        assert.ok(props.every(p => p === "opacity" || p === "transform"), `${frames.name} animates ${props}`);
    }
});

test("a button press scales to 0.97 and a view fades in over 120ms", () => {
    const css = read("shell.css");
    assert.match(css, /button:active:not\(:disabled\)\s*\{[^}]*transform:\s*scale\(0\.97\)/);
    assert.match(css, /button\s*\{[^}]*transition:\s*transform 140ms/);
    assert.match(css, /\[data-view\]:not\(\[hidden\]\)\s*\{[^}]*animation:\s*view-in 120ms/);
    assert.ok(keyframes(css).some(k => k.name === "view-in" && /opacity/.test(k.body)));
});

test("results rise 4px over 160ms and the progress bar moves by transform only", () => {
    const css = read("shell.css");
    const frames = Object.fromEntries(keyframes(css).map(k => [k.name, k.body]));
    assert.match(frames.rise, /translateY\(4px\)/);
    assert.match(css, /\.rise\s*\{[^}]*animation:\s*rise 160ms/);
    for (const i of [1, 2, 3, 4]) assert.match(css, new RegExp(`\\.rise\\.r${i}\\s*\\{[^}]*animation-delay:\\s*${i * 30}ms`));
    assert.match(css, /\.bar i\s*\{[^}]*animation:\s*bar-move[^;]*infinite/);
    assert.match(frames["bar-move"], /transform/);
    const normal = css.slice(0, css.indexOf("@media (prefers-reduced-motion"));
    assert.ok(!/\.bar i\s*\{[^}]*left:\s*34%/.test(normal), "the bar still moves with left");
});

test("with reduced motion the press, the rise and the bar stand still, and only the short fade stays", () => {
    const css = read("shell.css");
    const at = css.indexOf("@media (prefers-reduced-motion: reduce)");
    assert.ok(at >= 0, "no reduced-motion block");
    const block = blockAfter(css, at);
    assert.match(block, /button:active:not\(:disabled\)\s*\{[^}]*transform:\s*none/);
    assert.match(block, /\.rise\s*\{[^}]*animation:\s*none/);
    assert.match(block, /\.bar i\s*\{[^}]*animation:\s*none/);
    // Every animation the file defines, apart from the fade, is switched off there.
    const named = [...css.matchAll(/animation:\s*([\w-]+)/g)].map(m => m[1]).filter(n => n !== "view-in" && n !== "none");
    for (const name of new Set(named)) {
        assert.ok(["rise", "bar-move", "panel-in"].includes(name), `${name} is not covered by the reduced-motion block`);
    }
    assert.ok(!/view-in/.test(block), "the fade should stay");
});

// --- the narrow layout ---

const NARROW = "@media (max-width: 859.98px)";
const narrowCss = () => {
    const css = read("shell.css");
    const at = css.indexOf(NARROW);
    assert.ok(at >= 0, `shell.css has no ${NARROW}`);
    return blockAfter(css, at);
};

test("below 860px the toolbar is two rows of grid areas and the sidebar and shell give way to them", () => {
    const block = narrowCss();
    assert.match(block, /grid-template-areas:\s*"brand mode nav"\s*"bar bar go"\s*"main main main"/);
    assert.match(block, /\.toolbar,\s*\.shell,\s*\.sidebar\s*\{[^}]*display:\s*contents/);
    assert.ok(!/\bnav\s*\{[^}]*display:\s*contents/.test(block) && !/\.views\s*\{[^}]*display:\s*contents/.test(block), "nav and main keep their boxes");
    for (const [selector, area] of [[".brand", "brand"], [".seg", "mode"], [".nav", "nav"], [".targets", "bar"], [".go", "go"], [".views", "main"]]) {
        assert.match(block, new RegExp(`${selector.replace(".", "\\.")}\\s*\\{[^}]*grid-area:\\s*${area}`), `${selector} has no area`);
    }
});

test("the narrow bar shows its label and a chevron, and the navigation shows icons only without losing its names", () => {
    const block = narrowCss();
    assert.match(block, /\.targets::before\s*\{[^}]*content:\s*"What a scan checks"/);
    assert.match(block, /\.targets::after\s*\{/);
    assert.match(block, /\.nav \.label\s*\{[^}]*clip:/);
    assert.ok(!/\.nav \.label\s*\{[^}]*display:\s*none/.test(block), "a hidden label has no name");
    assert.ok(!/aria-label="What this scan checks"/.test(page), "the bar's own label would hide its text from a screen reader");
});

test("the narrow panel is the sidebar block, fixed over the results, out of the tab order until shown, with a scrim behind it", () => {
    const block = narrowCss();
    assert.match(page, /<div id="sc-scrim" class="scrim" hidden><\/div>/);
    assert.match(block, /#sc-side\s*\{[^}]*position:\s*fixed[^}]*visibility:\s*hidden/);
    assert.match(block, /#sc-side\.shown\s*\{[^}]*visibility:\s*visible/);
    assert.match(block, /\.scrim\s*\{[^}]*position:\s*fixed/);
    assert.ok(!/#sc-side\s*\{[^}]*display:\s*none/.test(block), "a display:none panel could not be opened");
    // Not drawn at all above 860px.
    assert.match(read("shell.css"), /(^|\n)\.scrim\s*\{\s*display:\s*none/);
    assert.match(read("shell.css"), /prefers-reduced-motion[^]*#sc-side\s*\{[^}]*transition:\s*none/);
});

test("main.js gives the Scan screen matchMedia, and the controller starts the panel and closes it when a scan starts", () => {
    assert.match(main, /matchMedia:\s*query\s*=>\s*window\.matchMedia\(query\)/);
    const controller = read("scan-controller.js");
    assert.match(controller, /Panel\.start\(/);
    assert.match(controller, /panel\.close\(false\)/);
});

test("no script uses an array method on a NodeList or HTMLCollection (the fake document returns arrays, a browser does not)", () => {
    const methods = "find|findIndex|map|filter|some|every|reduce|slice|includes|indexOf|flatMap|sort";
    const bad = new RegExp(`(querySelectorAll\\([^)]*\\)|\\.children|\\.childNodes)\\s*\\.(${methods})\\b`);
    for (const file of fs.readdirSync(new URL("../src", import.meta.url)).filter(f => f.endsWith(".js"))) {
        const line = read(file).split("\n").find(l => bad.test(l));
        assert.ok(!line, `${file}: ${line && line.trim()}`);
    }
});

test("no rule borrows --accent-ink as a background, and the scrim uses its own token", () => {
    const css = read("shell.css");
    assert.ok(!/background:\s*var\(--accent-ink\)/.test(css), "--accent-ink is the colour of text on the accent, not a background");
    assert.match(css, /\.scrim\s*\{[^}]*background:\s*var\(--scrim\)/);
    assert.ok(!/\.scrim\s*\{[^}]*opacity/.test(css), "the scrim carries its own alpha");
    assert.ok((css.match(/background:\s*var\(--field\)/g) || []).length >= 3, "fields, the chosen mode and the bar use --field");
});

test("every checkbox has one drawn style: a muted 2px edge, a field inside, the accent when ticked, and a tick in the on-accent colour", () => {
    const css = read("shell.css");
    const escaped = selector => selector.replace(/[\[\]().:]/g, "\\$&");
    const rule = selector => (css.match(new RegExp(`(?:^|\n)${escaped(selector)}\\s*\\{([^}]*)\\}`)) || [, ""])[1];
    const base = rule('input[type="checkbox"]');
    assert.match(base, /appearance:\s*none/);
    assert.match(base, /border:\s*2px solid var\(--muted\)/);
    assert.match(base, /background:\s*var\(--field\)/);
    assert.match(rule('input[type="checkbox"]:checked'), /background:\s*var\(--accent\)/);
    assert.match(rule('input[type="checkbox"]::after'), /border:\s*solid var\(--accent-ink\)/);
    assert.match(rule('input[type="checkbox"]:checked::after'), /opacity:\s*1/);
    assert.match(rule('input[type="checkbox"]:disabled'), /opacity:\s*0\.5/);
    assert.ok(!/accent-color/.test(css), "the native accent colour is no longer used");
});

// --- forced colours (Windows High Contrast) ---

test("with forced colours the focus ring, the checkbox, the chosen states and the progress bar use system colours, and the scrim keeps its own", () => {
    const css = read("shell.css");
    const at = css.indexOf("@media (forced-colors: active)");
    assert.ok(at >= 0, "no forced-colors block");
    const block = blockAfter(css, at);
    assert.match(block, /:focus-visible[^{]*\{[^}]*outline-color:\s*Highlight/);
    assert.match(block, /input\[type="checkbox"\]\s*\{[^}]*border-color:\s*ButtonText[^}]*background:\s*Field/);
    assert.match(block, /input\[type="checkbox"\]:checked\s*\{[^}]*border-color:\s*Highlight/);
    assert.match(block, /input\[type="checkbox"\]::after\s*\{[^}]*border-color:\s*Highlight/);
    for (const selector of ['.nav a[aria-current="page"]', ".seg button.on"]) {
        assert.ok(block.includes(selector), `${selector} has no border for the chosen state`);
    }
    assert.match(block, /\.chip\.on\s*\{[^}]*border-color:\s*Highlight/);
    assert.match(block, /\.bar i\s*\{[^}]*background:\s*Highlight/);
    assert.match(block, /\.scrim\s*\{[^}]*forced-color-adjust:\s*none/);
});
