// Keeps the documents in step with the code they describe. Plain Node, no
// dependencies: run with `node --test "desktop/tests/**/*.test.js"`.
// A document that disagrees with tokens.css, shell.css or a script fails here
// until one of them is changed.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { parseTokens, toRgb, contrast } from "./oklch.js";

const repo = new URL("../../", import.meta.url);
// Git on Windows checks files out with CRLF; every check below is written for LF.
const read = path => fs.readFileSync(new URL(path, repo), "utf8").replace(/\r\n/g, "\n");
const exists = path => fs.existsSync(new URL(path, repo));
const unique = list => [...new Set(list)];

const DESIGN = "docs/design-system.md";
const doc = () => read(DESIGN);

// The text of one `## ` section of a Markdown file, from its heading to the next.
function section(text, title) {
    const start = text.indexOf(`\n## ${title}`);
    assert.ok(start >= 0, `no "## ${title}" section`);
    const next = text.indexOf("\n## ", start + 1);
    return text.slice(start, next < 0 ? text.length : next);
}

const css = read("desktop/src/shell.css");
// The changelog section for the version in Cargo.toml (the release in preparation or the newest one made).
const cargoVersion = () => read("Cargo.toml").match(/\[workspace\.package\][\s\S]*?\nversion\s*=\s*"([^"]+)"/)[1];
const releaseSection = () => {
    const log = read("CHANGELOG.md");
    const at = log.indexOf(`## [${cargoVersion()}]`);
    assert.ok(at >= 0, `CHANGELOG.md has no section for ${cargoVersion()}`);
    const next = log.indexOf("\n## [", at + 1);
    return log.slice(at, next < 0 ? log.length : next);
};
// The Colour section has the light tables first and, after "### Dark theme", the dark ones.
const colourParts = () => section(doc(), "Colour").split("\n### Dark theme");
const lightColour = () => colourParts()[0];
const darkColour = () => { const parts = colourParts(); assert.equal(parts.length, 2, 'no "### Dark theme" subsection'); return parts[1]; };
const tokens = parseTokens(read("desktop/src/tokens.css"));
const PAIRS = [
    ["ink", "bg"], ["ink", "side"], ["ink", "bad-bg"], ["ink", "sus-bg"],
    ["muted", "bg"], ["muted", "side"],
    ["accent", "bg"], ["accent", "tint"], ["accent-ink", "accent"],
    ["bad", "bg"], ["bad", "bad-bg"], ["sus", "bg"], ["sus", "sus-bg"], ["ok", "bg"],
    ["ink", "field"], ["muted", "field"], ["accent", "field"],
];

test("every colour token is in the design document with its OKLCH value and hex fallback", () => {
    const text = lightColour();
    for (const name of Object.keys(tokens.oklch)) {
        const row = text.split("\n").find(line => line.startsWith(`| \`--${name}\``));
        assert.ok(row, `--${name} has no row in the colour table`);
        const { l, c, h, a } = tokens.oklch[name];
        const value = a === undefined ? `oklch(${l} ${c} ${h})` : `oklch(${l} ${c} ${h} / ${a})`;
        assert.ok(row.includes(value), `--${name}: the OKLCH value differs from tokens.css`);
        assert.ok(row.includes(tokens.hex[name]), `--${name}: the hex fallback differs from tokens.css`);
    }
});

test("every text pair is in the document with the ratio the code computes, to one decimal", () => {
    const text = lightColour();
    for (const [fg, bg] of PAIRS) {
        const ratio = contrast(toRgb(tokens.oklch[fg]), toRgb(tokens.oklch[bg])).toFixed(1);
        const row = text.split("\n").find(line => line.startsWith(`| \`--${fg}\` on \`--${bg}\``));
        assert.ok(row, `no contrast row for --${fg} on --${bg}`);
        assert.ok(row.includes(`| ${ratio} |`), `--${fg} on --${bg} should read ${ratio}: ${row}`);
    }
});

// The values a section names in backticks, such as `0.8125rem` or `700`.
const ticks = text => unique([...text.matchAll(/`([\d.]+(?:rem)?)`/g)].map(m => m[1]));
const used = (property, unit = "") => unique([...css.matchAll(new RegExp(`${property}:\\s*([\\d.]+)${unit}`, "g"))].map(m => m[1] + unit));

test("the type scale, weights and radii in the document are exactly the ones shell.css uses", () => {
    const text = doc();
    const sizes = ticks(section(text, "Type")).filter(v => v.endsWith("rem"));
    assert.deepEqual(sizes.sort(), used("font-size", "rem").sort(), "font sizes");
    const weights = ticks(section(text, "Type")).filter(v => /^[1-9]00$/.test(v));
    assert.deepEqual(weights.sort(), used("font-weight").sort(), "font weights");
    const radii = ticks(section(text, "Shape")).filter(v => v.endsWith("rem"));
    assert.deepEqual(radii.sort(), used("border-radius", "rem").sort(), "radii");
});

test("the font and its licence are named", () => {
    const type = section(doc(), "Type");
    assert.match(type, /Hanken Grotesk/);
    assert.match(type, /SIL Open Font License/i);
    assert.match(type, /desktop\/src\/fonts\/OFL\.txt/);
});

test("the new documents contain no em dash or en dash", () => {
    for (const file of ["docs/design-system.md", "desktop/tests/docs.test.js"].filter(exists)) {
        assert.ok(!/[\u2013\u2014]/.test(read(file)), `${file} contains a dash`);
    }
});

test("every class the components section names has a rule in shell.css", () => {
    const classes = unique([...section(doc(), "Components").matchAll(/`\.([a-z][\w-]*)`/g)].map(m => m[1]));
    assert.ok(classes.length >= 20, `only ${classes.length} classes are named`);
    for (const name of classes) {
        assert.ok(new RegExp(`\\.${name}(?![\\w-])`).test(css), `.${name} is named in the document but has no rule`);
    }
});

test("the layout numbers in the document are in shell.css, and the breakpoint is the one panel.js asks for", () => {
    const layout = section(doc(), "Layout");
    const values = unique([...layout.matchAll(/`([\d.]+(?:rem|px))`/g)].map(m => m[1]));
    assert.ok(values.length >= 6, "the layout section names too few numbers");
    for (const value of values) {
        assert.ok(css.includes(value), `${value} is in the document but not in shell.css`);
    }
    const asked = read("desktop/src/panel.js").match(/\(max-width: ([\d.]+px)\)/)[1];
    assert.ok(layout.includes(`\`${asked}\``), `the document does not name the breakpoint ${asked}`);
});

test("every duration in shell.css is in the motion section, and every one the section names is in shell.css", () => {
    const motion = section(doc(), "Motion");
    const inCss = unique([...css.matchAll(/\b(\d+ms|[\d.]+s)\b/g)].map(m => m[1])).filter(v => v !== "0s"); // 0s is no time at all
    for (const value of inCss) assert.ok(motion.includes(`\`${value}\``), `${value} is used in shell.css but not named under Motion`);
    for (const [, value] of motion.matchAll(/`(\d+ms|[\d.]+s)`/g)) assert.ok(css.includes(value), `${value} is named under Motion but not in shell.css`);
    assert.match(css, /prefers-reduced-motion/);
    assert.match(motion, /prefers-reduced-motion/);
});

test("the accessibility section names the focus ring and the target size the code uses", () => {
    const text = section(doc(), "Accessibility");
    assert.ok(css.includes("outline: 2px solid var(--accent)"));
    assert.match(text, /2 px ring/);
    assert.match(text, /`2\.25rem`/);
    for (const key of ["Escape", "Enter", "Space", "Tab"]) assert.ok(text.includes(key), `the keyboard map lacks ${key}`);
});

test("every preview flag the README lists is in the document's working-with-it section", () => {
    const flags = [...read("desktop/preview/README.md").matchAll(/^\| `([a-z-]+)` \|/gm)].map(m => m[1]);
    assert.ok(flags.length >= 19, `only ${flags.length} flags found`);
    const text = section(doc(), "Working with it");
    for (const flag of flags) assert.ok(text.includes(`\`${flag}\``), `the flag ${flag} is not in the document`);
    assert.match(text, /\?scale=125/);
});

// --- the screenshot script ---

const SHOTS = () => [...read("desktop/preview/screenshot.py").matchAll(/^    \("([a-z-]+)", "([^"]*)", (\d+), (\d+), "([^"]*)"\),$/gm)]
    .map(m => ({ name: m[1], url: m[2], w: Number(m[3]), h: Number(m[4]), click: m[5] }));

test("the screenshot script lists 13 shots, each with a unique name and a state the preview knows", () => {
    const shots = SHOTS();
    assert.equal(shots.length, 13);
    assert.equal(unique(shots.map(s => s.name)).length, 13);
    const flags = [...read("desktop/preview/README.md").matchAll(/^\| `([a-z-]+)` \|/gm)].map(m => m[1]);
    for (const shot of shots) {
        const state = (shot.url.match(/state=([a-z,-]+)/) || [, ""])[1];
        for (const flag of state.split(",").filter(Boolean)) assert.ok(flags.includes(flag), `${shot.name} uses an unknown flag ${flag}`);
    }
    assert.ok(shots.some(s => s.w === 720), "no narrow shot");
});

test("the preview README says how to make the screenshots, and the script has no dash", () => {
    const readme = read("desktop/preview/README.md");
    assert.match(readme, /screenshot\.py/);
    assert.match(readme, /xvfb-run/);
    assert.ok(!/[\u2013\u2014]/.test(read("desktop/preview/screenshot.py")));
});

// --- the screenshots ---

const pictures = text => [...text.matchAll(/!\[([^\]]*)\]\(([^)]+)\)/g)].map(m => ({ alt: m[1], path: m[2] }));

test("every image the design document shows exists, has alt text, and every file in docs/images is shown", () => {
    const shown = pictures(doc());
    assert.ok(shown.length >= 26, `only ${shown.length} images are shown`);
    for (const { alt, path } of shown) {
        assert.ok(alt.trim().length >= 10, `${path} needs real alt text`);
        assert.ok(exists(`docs/${path}`), `docs/${path} is missing`);
    }
    const files = fs.readdirSync(new URL("docs/images/", repo)).filter(f => f.endsWith(".png"));
    const names = shown.map(s => s.path.replace("images/", ""));
    for (const file of files) assert.ok(names.includes(file), `docs/images/${file} is not shown in the design document`);
    for (const shot of SHOTS()) {
        for (const suffix of ["", "-dark"]) assert.ok(files.includes(`${shot.name}${suffix}.png`), `the script makes ${shot.name}${suffix}.png but it is not in docs/images`);
    }
});

test("each image is under 250 KB and is a PNG of the size the script renders (2x)", () => {
    for (const shot of SHOTS()) {
        for (const suffix of ["", "-dark"]) {
            const bytes = fs.readFileSync(new URL(`docs/images/${shot.name}${suffix}.png`, repo));
            assert.ok(bytes.length < 250 * 1024, `${shot.name}${suffix}.png is ${Math.round(bytes.length / 1024)} KB`);
            assert.equal(bytes.readUInt32BE(16), shot.w * 2, `${shot.name}${suffix}.png width`);
            assert.equal(bytes.readUInt32BE(20), shot.h * 2, `${shot.name}${suffix}.png height`);
        }
    }
});

// --- the README and the other documents ---

const documents = ["README.md", "desktop/README.md", "CHANGELOG.md", "docs/design-system.md"].filter(exists);
const dirOf = file => file.includes("/") ? file.slice(0, file.lastIndexOf("/") + 1) : "";

test("every relative link and image in the documents points at a file that exists", () => {
    for (const file of documents) {
        const links = [...read(file).matchAll(/!?\[[^\]]*\]\(([^)\s]+)\)/g)].map(m => m[1]).filter(l => !/^(https?:|mailto:|#)/.test(l));
        for (const link of links) {
            const target = dirOf(file) + link.split("#")[0];
            assert.ok(exists(target), `${file} links to ${link}, which is not there`);
        }
    }
});

test("the README names no file in docs/ that is missing", () => {
    for (const path of unique([...read("README.md").matchAll(/`(docs\/[\w./-]+)`/g)].map(m => m[1]))) {
        assert.ok(exists(path), `README.md names ${path}, which is not there`);
    }
});

test("the README tells where the project stands and shows the app, and the checksum step works with one file", () => {
    const readme = read("README.md");
    assert.ok(!/is in progress/.test(readme), "the status still says a phase is in progress");
    assert.match(readme, /redesigned desktop app/);
    assert.match(readme, /network scan \(5\.3\) is next/);
    assert.match(readme, /sha256sum -c --ignore-missing checksums\.txt/);
    assert.match(readme, /!\[[^\]]{10,}\]\(docs\/images\/scan-results\.png\)/);
    assert.match(readme, /docs\/design-system\.md/);
});

// --- the desktop README ---

const where = ["desktop/src/", "desktop/preview/", "desktop/tests/", "desktop/src-tauri/src/", "desktop/src-tauri/", "desktop/", ""];
const runtime = new Set(["settings.json"]); // made by the app when it runs, not in the repository
const found = name => where.some(dir => exists(dir + name));

test("every script in desktop/src is named in the desktop README, and every file it names exists", () => {
    const readme = read("desktop/README.md");
    const scripts = fs.readdirSync(new URL("desktop/src/", repo)).filter(f => f.endsWith(".js"));
    assert.ok(scripts.length >= 12, `only ${scripts.length} scripts found`);
    for (const script of scripts) assert.ok(readme.includes(`\`${script}\``), `${script} is not named in desktop/README.md`);
    for (const name of unique([...readme.matchAll(/`([\w-]+\.(?:js|css|html|rs|py|json|md))`/g)].map(m => m[1]))) {
        assert.ok(runtime.has(name) || found(name), `desktop/README.md names ${name}, which is not there`);
    }
});

test("the desktop README describes the four views and no longer the old Scan section", () => {
    const readme = read("desktop/README.md");
    for (const heading of ["## Views", "### Scan", "### History", "### Site blocking", "### Signatures"]) {
        assert.ok(readme.includes(`\n${heading}`), `no ${heading} heading`);
    }
    assert.ok(!/collapsed group/.test(readme), "the old collapsed group is still described");
    assert.ok(!/row under the header/.test(readme), "the key row under the header is still described");
    assert.ok(!/Only non-clean results are saved/.test(readme), "the history claim is still the old, incomplete one");
    assert.match(readme, /node --test "desktop\/tests\/\*\*\/\*\.test\.js"/);
    assert.match(readme, /docs\/design-system\.md/);
});

// --- the changelog ---

test("the changelog has the redesign in this version's section, with a Known limitations list", () => {
    const log = read("CHANGELOG.md");
    const unreleased = releaseSection();
    assert.ok(unreleased.length > 500, "no section for this version");
    assert.match(unreleased, /redesigned desktop app/);
    for (const part of ["History", "Site blocking", "Signatures", "focus", "860 px", "docs/design-system.md"]) {
        assert.ok(unreleased.includes(part), `the Unreleased section does not mention ${part}`);
    }
    const limits = unreleased.slice(unreleased.indexOf("### Known limitations"));
    assert.ok(limits.startsWith("### Known limitations"), "no Known limitations heading in Unreleased");
    assert.ok([...limits.matchAll(/^- /gm)].length >= 8, "the limitations list is short");
    assert.match(limits, /save only the files they flag/i);
    assert.match(limits, /only its format/i);
    assert.match(limits, /AppImage/);
    assert.ok(!/[\u2013\u2014]/.test(log), "the changelog has a dash");
    assert.match(log.slice(0, log.indexOf("\n## [", log.indexOf("## [Unreleased]") + 1)), /## \[Unreleased\]/);
});

// --- CI ---

test("rust-ci.yml runs every shell script test in .github/scripts in a scripts job", () => {
    const ci = read(".github/workflows/rust-ci.yml");
    const tests = fs.readdirSync(new URL(".github/scripts/", repo)).filter(f => /^test-.*\.sh$/.test(f));
    assert.ok(tests.length >= 3, `only ${tests.length} script tests found`);
    assert.match(ci, /\n  scripts:\n/);
    for (const name of tests) assert.ok(ci.includes(`bash .github/scripts/${name}`), `${name} is not run by rust-ci.yml`);
    assert.ok(ci.includes("bash .github/scripts/check-tauri-config.sh"), "check-tauri-config.sh is not run by rust-ci.yml");
    assert.match(ci, /python3 --version/);
    assert.match(ci, /gpg --version/);
    assert.match(ci, /jq --version/);
});

test("release.yml no longer says it has never run, and points at the record of the dry run", () => {
    const release = read(".github/workflows/release.yml");
    assert.ok(!/never actually run/.test(release), "the old note is still there");
    assert.match(release, /dry run passed on 05\/11\/2026/);
    assert.match(release, /draft release only/);
    assert.match(release, /docs\/phase5-helper-release-design\.md/);
    assert.ok(exists("docs/phase5-helper-release-design.md"));
    assert.match(read("docs/phase5-helper-release-design.md"), /dry run/i);
});

test("documents are read with LF line endings, so a Windows checkout (CRLF) is checked the same way", () => {
    for (const file of ["README.md", "CHANGELOG.md", "docs/design-system.md", ".github/workflows/rust-ci.yml", ".github/workflows/release.yml"]) {
        assert.ok(!read(file).includes("\r"), `${file} was read with a carriage return`);
    }
});

test("the attach-assets script test starts with the runner's GITHUB_REPOSITORY removed, so 'not set' really is not set", () => {
    assert.match(read(".github/scripts/test-attach-release-assets.sh"), /env -u GITHUB_REPOSITORY /);
});

// --- the theme in the preview and the screenshots ---

test("the preview takes ?theme=light or ?theme=dark and sets data-theme, and its README says so", () => {
    const script = read("desktop/preview/preview.js");
    assert.match(script, /searchParams\.get\("theme"\)|get\("theme"\)/);
    assert.match(script, /setAttribute\("data-theme", theme\)/);
    assert.match(script, /\["light", "dark"\]\.includes\(theme\)/);
    const readme = read("desktop/preview/README.md");
    assert.match(readme, /\?theme=dark/);
    assert.match(readme, /--theme/);
});

test("the screenshot script makes each shot in both themes, the dark ones named -dark", () => {
    const script = read("desktop/preview/screenshot.py");
    assert.match(script, /"--theme"/);
    assert.match(script, /name \+ \("-dark" if theme == "dark" else ""\) \+ "\.png"/);
    assert.match(script, /theme=%s|theme=\{theme\}/);
    assert.match(read("desktop/preview/README.md"), /26/);
});

test("the dark colours are in the document with their OKLCH values, fallbacks and ratios, as in tokens.css", () => {
    const text = darkColour();
    for (const name of Object.keys(tokens.oklch)) {
        const row = text.split("\n").find(line => line.startsWith(`| \`--${name}\``));
        assert.ok(row, `--${name} has no row in the dark colour table`);
        const { l, c, h, a } = tokens.dark.oklch[name];
        const value = a === undefined ? `oklch(${l} ${c} ${h})` : `oklch(${l} ${c} ${h} / ${a})`;
        assert.ok(row.includes(value), `dark --${name}: the OKLCH value differs from tokens.css`);
        assert.ok(row.includes(tokens.dark.hex[name]), `dark --${name}: the hex fallback differs from tokens.css`);
    }
    for (const [fg, bg] of PAIRS) {
        const ratio = contrast(toRgb(tokens.dark.oklch[fg]), toRgb(tokens.dark.oklch[bg])).toFixed(1);
        const row = text.split("\n").find(line => line.startsWith(`| \`--${fg}\` on \`--${bg}\``));
        assert.ok(row, `no dark contrast row for --${fg} on --${bg}`);
        assert.ok(row.includes(`| ${ratio} |`), `dark --${fg} on --${bg} should read ${ratio}: ${row}`);
    }
});

test("the document explains how the theme is chosen, and no longer says the app is light only", () => {
    const text = doc();
    assert.ok(!/Light theme only/i.test(text), "the old light-only note is still there");
    const dark = darkColour();
    for (const part of ["prefers-color-scheme", "data-theme", "color-scheme", "no switch"]) assert.ok(dark.includes(part), `the dark section does not mention ${part}`);
});

test("the working-with-it section names ?theme and the 26 screenshots the script makes", () => {
    const text = section(doc(), "Working with it");
    assert.match(text, /\?theme=dark/);
    assert.match(text, /\?theme=light/);
    assert.match(text, /26 screenshots/);
});

// --- README and changelog for the dark theme ---

test("the README shows the app in light and in dark, and says it follows the system", () => {
    const readme = read("README.md");
    assert.match(readme, /!\[[^\]]{10,}\]\(docs\/images\/scan-results\.png\)/);
    assert.match(readme, /!\[[^\]]{10,}\]\(docs\/images\/scan-results-dark\.png\)/);
    assert.match(readme, /light or dark setting/);
});

test("the changelog and the desktop README mention the dark theme, the drawn checkboxes and forced colours", () => {
    const log = read("CHANGELOG.md");
    const unreleased = releaseSection();
    assert.match(unreleased, /dark theme/i);
    assert.match(unreleased, /High Contrast|forced colours/i);
    assert.match(unreleased, /checkbox/i);
    assert.match(read("desktop/README.md"), /light and dark/);
});

// --- the release notes must not contradict themselves or the code ---

test("the section for this version says nothing that a later bullet or the code has made untrue", () => {
    const text = releaseSection();
    for (const stale of [/comes in a later PR/, /collapsed group/, /key row under the header/, /instead of grouped lists/, /moved from a row under the header/]) {
        assert.ok(!stale.test(text), `the 0.2.0 notes still say ${stale}`);
    }
    const rustVersion = read("core/Cargo.toml").match(/^rust-version = "([^"]+)"/m)[1];
    assert.ok(text.includes(`raised from 1.74 to ${rustVersion}`), `the notes should say the declared rust-version is ${rustVersion}`);
    assert.ok(!/\b1\.93\b/.test(text), "the notes still mention Rust 1.93");
    assert.ok(read(".github/workflows/rust-ci.yml").includes(`dtolnay/rust-toolchain@${rustVersion}`), "the msrv job does not use the declared version");
});
