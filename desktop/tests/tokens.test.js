// Checks the colour tokens and the font files in desktop/src/tokens.css.
// No dependencies: run with `node --test "desktop/tests/**/*.test.js"`.
// The values are what the redesign plan fixed after the contrast check, so a
// later edit that breaks a text pair or a fallback fails here.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { parseTokens, toRgb, fromHex, contrast } from "./oklch.js";

const src = new URL("../src/", import.meta.url);
const css = fs.readFileSync(new URL("tokens.css", src), "utf8");
const tokens = parseTokens(css);

const NAMES = ["bg", "side", "ink", "muted", "accent", "accent-ink", "tint", "line",
    "bad", "bad-bg", "sus", "sus-bg", "ok", "field", "scrim"];

// Text colour, surface, and the least ratio WCAG AA asks of body text.
const PAIRS = [
    ["ink", "bg"], ["ink", "side"], ["ink", "bad-bg"], ["ink", "sus-bg"],
    ["muted", "bg"], ["muted", "side"],
    ["accent", "bg"], ["accent", "tint"], ["accent-ink", "accent"],
    ["bad", "bg"], ["bad", "bad-bg"], ["sus", "bg"], ["sus", "sus-bg"], ["ok", "bg"],
    ["ink", "field"], ["muted", "field"], ["accent", "field"],
];

test("every colour token is defined as OKLCH", () => {
    for (const name of NAMES) {
        assert.ok(tokens.oklch[name], `--${name} is missing`);
    }
});

test("every token is inside the sRGB gamut", () => {
    for (const name of NAMES) {
        assert.ok(toRgb(tokens.oklch[name]).inGamut, `--${name} is outside sRGB`);
    }
});

test("each text pair meets WCAG AA (4.5)", () => {
    for (const [fg, bgName] of PAIRS) {
        const ratio = contrast(toRgb(tokens.oklch[fg]), toRgb(tokens.oklch[bgName]));
        assert.ok(ratio >= 4.5, `--${fg} on --${bgName} is ${ratio.toFixed(2)}`);
    }
});

test("every OKLCH token has a hex fallback within 1/255 per channel", () => {
    for (const name of NAMES) {
        assert.ok(tokens.hex[name], `--${name} has no hex fallback`);
        const want = toRgb(tokens.oklch[name]);
        const got = fromHex(tokens.hex[name]);
        for (const ch of ["r", "g", "b"]) {
            assert.ok(Math.abs(want[ch] - got[ch]) <= 1, `--${name} ${ch}: ${got[ch]} vs ${want[ch]}`);
        }
    }
});

test("the fallbacks meet the same contrast pairs", () => {
    for (const [fg, bgName] of PAIRS) {
        const ratio = contrast(fromHex(tokens.hex[fg]), fromHex(tokens.hex[bgName]));
        assert.ok(ratio >= 4.5, `fallback --${fg} on --${bgName} is ${ratio.toFixed(2)}`);
    }
});

test("four Hanken Grotesk weights are declared with swap and the files exist", () => {
    for (const weight of [400, 500, 600, 700]) {
        const rule = css.match(new RegExp(`@font-face\\s*\\{[^}]*font-weight:\\s*${weight}\\s*;[^}]*\\}`));
        assert.ok(rule, `no @font-face for ${weight}`);
        assert.match(rule[0], /font-family:\s*"Hanken Grotesk"/);
        assert.match(rule[0], /font-display:\s*swap/);
        const url = rule[0].match(/url\("([^"]+)"\)/);
        assert.ok(url, `no url for ${weight}`);
        assert.ok(fs.existsSync(new URL(url[1], src)), `${url[1]} is missing`);
    }
});

test("the font licence ships with the fonts", () => {
    const licence = fs.readFileSync(new URL("fonts/OFL.txt", src), "utf8");
    assert.match(licence, /SIL OPEN FONT LICENSE/i);
});

test("the scrim keeps its alpha in the OKLCH value and in the hex fallback, and they agree", () => {
    assert.equal(tokens.oklch.scrim.a, 0.3);
    const hex = tokens.hex.scrim;
    assert.match(hex, /^#[0-9a-f]{8}$/, "the fallback needs eight digits");
    assert.ok(Math.abs(fromHex(hex).a - Math.round(0.3 * 255)) <= 1);
});

test("a token without an alpha has none, and every other token has a six digit fallback", () => {
    assert.equal(tokens.oklch.bg.a, undefined);
    for (const name of NAMES.filter(n => n !== "scrim")) assert.match(tokens.hex[name], /^#[0-9a-f]{6}$/);
});

// --- the dark theme ---
// The dark values are written twice: under prefers-color-scheme (when the system
// is dark and the root is not marked light) and under data-theme="dark" (to force
// it for the preview and the tests). The two blocks must be the same.

const THEMES = [["light", tokens], ["dark (system)", { oklch: tokens.media.oklch, hex: tokens.media.hex }],
    ["dark (data-theme)", { oklch: tokens.dark.oklch, hex: tokens.dark.hex }]];

test("the dark theme has a value and a hex fallback for every token, in both blocks, and the blocks agree", () => {
    for (const name of NAMES) {
        for (const [label, set] of THEMES.slice(1)) {
            assert.ok(set.oklch[name], `--${name} has no OKLCH value in ${label}`);
            assert.ok(set.hex[name], `--${name} has no hex fallback in ${label}`);
        }
        assert.deepEqual(tokens.media.oklch[name], tokens.dark.oklch[name], `--${name} differs between the two dark blocks`);
        assert.equal(tokens.media.hex[name], tokens.dark.hex[name], `--${name} fallback differs between the two dark blocks`);
    }
});

test("every dark token is inside the sRGB gamut", () => {
    for (const name of NAMES) assert.ok(toRgb(tokens.dark.oklch[name]).inGamut, `dark --${name} is outside sRGB`);
});

test("each text pair meets WCAG AA (4.5) in the dark theme, for the values and for the fallbacks", () => {
    for (const [fg, bgName] of PAIRS) {
        const ratio = contrast(toRgb(tokens.dark.oklch[fg]), toRgb(tokens.dark.oklch[bgName]));
        assert.ok(ratio >= 4.5, `dark --${fg} on --${bgName} is ${ratio.toFixed(2)}`);
        const fallback = contrast(fromHex(tokens.dark.hex[fg]), fromHex(tokens.dark.hex[bgName]));
        assert.ok(fallback >= 4.5, `dark fallback --${fg} on --${bgName} is ${fallback.toFixed(2)}`);
    }
});

test("every dark hex fallback is within 1/255 per channel, and the dark scrim keeps its alpha", () => {
    for (const name of NAMES) {
        const want = toRgb(tokens.dark.oklch[name]);
        const got = fromHex(tokens.dark.hex[name]);
        for (const ch of ["r", "g", "b"]) assert.ok(Math.abs(want[ch] - got[ch]) <= 1, `dark --${name} ${ch}: ${got[ch]} vs ${want[ch]}`);
    }
    assert.equal(tokens.dark.oklch.scrim.a, 0.62);
    assert.ok(Math.abs(fromHex(tokens.dark.hex.scrim).a - Math.round(0.62 * 255)) <= 1);
});

test("in both themes the edge of a checkbox and the focus ring reach 3 to 1, and the chosen mode stands out from the sidebar", () => {
    for (const [label, set] of [["light", tokens], ["dark", tokens.dark]]) {
        const ratio = (a, b) => contrast(toRgb(set.oklch[a]), toRgb(set.oklch[b]));
        assert.ok(ratio("muted", "field") >= 3, `${label}: the checkbox edge`);
        assert.ok(ratio("accent", "bg") >= 3 && ratio("accent", "side") >= 3, `${label}: the focus ring`);
        assert.ok(ratio("field", "side") >= 1.05, `${label}: --field on --side is ${ratio("field", "side").toFixed(2)}`);
    }
});

test("the colour scheme follows the system, and a data-theme forces it", () => {
    const text = css.replace(/\/\*[\s\S]*?\*\//g, "");
    assert.match(text, /:root\s*\{[^}]*color-scheme:\s*light dark/);
    assert.match(text, /:root\[data-theme="light"\]\s*\{[^}]*color-scheme:\s*light/);
    assert.match(text, /:root\[data-theme="dark"\]\s*\{[^}]*color-scheme:\s*dark/);
    assert.match(text, /@media \(prefers-color-scheme: dark\)\s*\{\s*:root:not\(\[data-theme="light"\]\)/);
});
