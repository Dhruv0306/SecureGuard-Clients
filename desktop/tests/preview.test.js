// Checks the preview harness (desktop/preview): a stand-in for the Tauri
// bridge so the real page can be opened in a browser and screenshotted. The
// important part is the first test: it fails when a command exists that the
// stand-in does not answer, so the harness cannot quietly drift from the app.
// Run with `node --test "desktop/tests/**/*.test.js"`.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const text = rel => fs.readFileSync(new URL(rel, import.meta.url), "utf8");

const plain = value => JSON.parse(JSON.stringify(value));

// The commands the app registers (main.rs) and the ones the page calls (main.js).
const registered = [...text("../src-tauri/src/main.rs").matchAll(/commands::([a-z_]+_cmd)/g)].map(m => m[1]);
const called = [...new Set([...text("../src/main.js").matchAll(/invoke\("([a-z_]+_cmd)"/g)].map(m => m[1]))];

function load(search = "") {
    const listeners = {};
    const context = { location: { search }, setTimeout, clearTimeout, console };
    context.window = context;
    for (const file of ["fixtures.js", "stub.js"]) {
        vm.runInNewContext(text(`../preview/${file}`), context);
    }
    return context;
}

test("the stand-in answers every command the app registers and every command the page calls", () => {
    assert.ok(registered.length >= 19, "main.rs lists few commands: has its layout changed?");
    const { __TAURI__ } = load();
    const have = __TAURI__.core.commands;
    for (const name of new Set([...registered, ...called])) {
        assert.ok(have.includes(name), `no stand-in for ${name}`);
    }
    for (const name of have) {
        assert.ok(registered.includes(name), `${name} is in the stand-in but not registered in main.rs`);
    }
});

// --- the sample data on its own ---

function fixtures(search = "") {
    const context = { location: { search } };
    context.window = context;
    vm.runInNewContext(text("../preview/fixtures.js"), context);
    return context.PreviewFixtures;
}

test("flags are read from the state parameter, split on commas, and other parameters are ignored", () => {
    const F = fixtures();
    assert.deepEqual([...F.parseFlags("?state=results,blocking-on")], ["results", "blocking-on"]);
    assert.deepEqual([...F.parseFlags("?x=1&state=clean")], ["clean"]);
    assert.deepEqual([...F.parseFlags("")], []);
    assert.deepEqual([...F.parseFlags(undefined)], []);
});

test("a report has the counts the page reads, consistent with its findings", () => {
    const F = fixtures();
    for (const flag of ["results", "clean", "stopped"]) {
        const r = plain(F.report(new Set([flag])));
        assert.equal(r.malicious + r.suspicious, r.findings.length, flag);
        assert.equal(r.clean + r.findings.length, r.scanned, flag);
        for (const key of ["skipped_excluded", "skipped_too_large", "skipped_links_or_special", "unreadable_files", "unreadable_dirs", "elapsed_ms"]) {
            assert.equal(typeof r[key], "number", `${flag}: ${key}`);
        }
    }
    assert.equal(F.report(new Set(["clean"])).findings.length, 0);
    assert.equal(F.report(new Set(["stopped"])).stop_reason, "cancelled");
    assert.equal(F.report(new Set()).stop_reason, "completed");
});

test("each finding has the fields the results list reads", () => {
    for (const f of fixtures().FINDINGS) {
        assert.equal(typeof f.path, "string");
        assert.ok(["Malicious", "Suspicious"].includes(f.result.verdict));
        assert.ok(f.result.contributions.length > 0 && typeof f.result.contributions[0].points === "number");
    }
});

test("the helper, key and sync samples change with their flags", () => {
    const F = fixtures();
    assert.equal(F.helper(new Set(["blocking-on"])).running, true);
    assert.equal(F.helper(new Set(["blocking-unsupported"])).supported, false);
    assert.deepEqual(plain(F.helper(new Set())), { running: false, supported: true, reason: "" });
    assert.equal(F.keyStatus(new Set(["key-env"]), false).source, "environment");
    assert.equal(F.keyStatus(new Set(), true).source, "settings");
    assert.equal(F.keyStatus(new Set(), false).source, "none");
    assert.equal(F.sync(new Set(["sync-failed"])).feed_errors.length, 1);
    assert.equal(F.sync(new Set(["sync-cooldown"])).retry_after_secs, 240);
    assert.equal(F.sync(new Set()).feed_errors.length, 0);
    assert.equal(F.signatureStatus(new Set(["first-run"])).last_checked_at, null);
});

test("the sample data contains no em dash or en dash", () => {
    assert.ok(!/[\u2013\u2014]/.test(text("../preview/fixtures.js")));
});
