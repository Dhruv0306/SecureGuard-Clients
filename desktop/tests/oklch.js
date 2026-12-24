// Test helper for desktop/src/tokens.css. Not a test file: the CI glob only
// picks up *.test.js. Converts OKLCH to 8-bit sRGB and computes WCAG contrast,
// so the colour tokens can be checked without a browser.

// Text between the braces of the block that starts at `open` (the "{").
function blockAt(text, open) {
    let depth = 0;
    for (let i = open; i < text.length; i++) {
        if (text[i] === "{") depth++;
        else if (text[i] === "}" && --depth === 0) return text.slice(open + 1, i);
    }
    throw new Error("unbalanced braces");
}

function declarations(block) {
    const out = {};
    for (const m of block.matchAll(/--([a-z-]+)\s*:\s*([^;]+);/g)) out[m[1]] = m[2].trim();
    return out;
}

function parseValues(block, hex) {
    const out = {};
    for (const [name, value] of Object.entries(declarations(block))) {
        if (hex) {
            if (/^#[0-9a-f]{6}([0-9a-f]{2})?$/i.test(value)) out[name] = value.toLowerCase();
            continue;
        }
        const m = value.match(/^oklch\(\s*([\d.]+)\s+([\d.]+)\s+([\d.]+)\s*(?:\/\s*([\d.]+)\s*)?\)$/);
        if (m) out[name] = { l: Number(m[1]), c: Number(m[2]), h: Number(m[3]), ...(m[4] === undefined ? {} : { a: Number(m[4]) }) };
    }
    return out;
}

// The block that follows `selector` in `text`, or "" when there is none.
function blockOf(text, selector) {
    const at = text.indexOf(selector);
    return at === -1 ? "" : blockAt(text, text.indexOf("{", at));
}

// Reads tokens.css. The light values are the :root block (OKLCH) and the :root
// block inside `@supports not (color: oklch(0 0 0))` (hex). The dark values are
// written twice, under `@media (prefers-color-scheme: dark)` and under
// `:root[data-theme="dark"]`, each with its own hex fallbacks.
// Returns { oklch, hex, media: { oklch, hex }, dark: { oklch, hex } }.
export function parseTokens(css) {
    const text = css.replace(/\/\*[\s\S]*?\*\//g, "");
    const supports = text.indexOf("@supports not (color: oklch(0 0 0))");
    const head = supports === -1 ? text : text.slice(0, supports);
    const inner = supports === -1 ? "" : blockAt(text, text.indexOf("{", supports));
    const MEDIA = "@media (prefers-color-scheme: dark)";
    const lightOf = part => {
        const rootAt = part.search(/:root\s*\{/);
        return rootAt === -1 ? "" : blockAt(part, part.indexOf("{", rootAt));
    };
    if (lightOf(head) === "") throw new Error("no :root block");
    const mediaOf = part => blockOf(blockOf(part, MEDIA), ':root:not([data-theme="light"])');
    return {
        oklch: parseValues(lightOf(head), false),
        hex: parseValues(lightOf(inner), true),
        media: { oklch: parseValues(mediaOf(head), false), hex: parseValues(mediaOf(inner), true) },
        dark: {
            oklch: parseValues(blockOf(head, ':root[data-theme="dark"]'), false),
            hex: parseValues(blockOf(inner, ':root[data-theme="dark"]'), true),
        },
    };
}

const encode = x => (x <= 0.0031308 ? 12.92 * x : 1.055 * Math.pow(x, 1 / 2.4) - 0.055);

// { l: 0..1, c, h: degrees } to { r, g, b: 0..255 integers, inGamut }.
export function toRgb({ l, c, h }) {
    const a = c * Math.cos((h * Math.PI) / 180);
    const b = c * Math.sin((h * Math.PI) / 180);
    const l_ = Math.pow(l + 0.3963377774 * a + 0.2158037573 * b, 3);
    const m_ = Math.pow(l - 0.1055613458 * a - 0.0638541728 * b, 3);
    const s_ = Math.pow(l - 0.0894841775 * a - 1.291485548 * b, 3);
    const lin = [
        4.0767416621 * l_ - 3.3077115913 * m_ + 0.2309699292 * s_,
        -1.2684380046 * l_ + 2.6097574011 * m_ - 0.3413193965 * s_,
        -0.0041960863 * l_ - 0.7034186147 * m_ + 1.707614701 * s_,
    ];
    const inGamut = lin.every(v => v >= -0.0005 && v <= 1.0005);
    const [r, g, bl] = lin.map(v => Math.round(Math.min(1, Math.max(0, encode(Math.min(1, Math.max(0, v))))) * 255));
    return { r, g, b: bl, inGamut };
}

// "#rrggbb" or "#rrggbbaa" to { r, g, b, a: 0..255 } (a is 255 without an alpha).
export function fromHex(hex) {
    const n = parseInt(hex.slice(1, 7), 16);
    return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255, a: hex.length === 9 ? parseInt(hex.slice(7), 16) : 255 };
}

function luminance({ r, g, b }) {
    const f = v => {
        const s = v / 255;
        return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
}

// WCAG 2 contrast ratio of two 8-bit sRGB colours (1 to 21).
export function contrast(a, b) {
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (hi + 0.05) / (lo + 0.05);
}
