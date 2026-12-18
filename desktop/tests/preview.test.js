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
// The commands the app registers (main.rs) and the ones the page's scripts call.
const registered = [...text("../src-tauri/src/main.rs").matchAll(/commands::([a-z_]+_cmd)/g)].map(m => m[1]);
const sources = fs.readdirSync(new URL("../src", import.meta.url)).filter(f => f.endsWith(".js"));
const called = [...new Set(sources.flatMap(f => [...text(`../src/${f}`).matchAll(/invoke\("([a-z_]+_cmd)"/g)].map(m => m[1])))];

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
    for (const name of ["recent_scans_cmd", "sync_signatures_cmd", "block_domain_cmd"]) {
        assert.ok(called.includes(name), `the page no longer seems to call ${name}`);
    }
    for (const name of new Set([...registered, ...called])) {
        assert.ok(have.includes(name), `no stand-in for ${name}`);
    }
    for (const name of have) {
        assert.ok(registered.includes(name), `${name} is in the stand-in but not registered in main.rs`);
    }
});

test("every command can be called once and answers with data of the right kind", async () => {
    const { __TAURI__ } = load();
    const { invoke } = __TAURI__.core;
    const args = {
        scan_file_cmd: { path: "/x/a.exe" }, scan_folder_cmd: { path: "/x", recursive: true },
        scan_selected_cmd: { paths: ["/x"], preset: "custom", recursive: true },
        save_auth_key_cmd: { key: "k" }, block_domain_cmd: { domain: "a.example" }, unblock_domain_cmd: { domain: "a.example" },
    };
    for (const name of __TAURI__.core.commands) {
        if (name === "exit_app_cmd") continue;
        await invoke(name, args[name] || {});
    }
    const report = plain(await invoke("scan_quick_cmd"));
    assert.ok(Array.isArray(report.findings) && typeof report.scanned === "number");
    assert.ok(Array.isArray(plain(await invoke("recent_scans_cmd", { limit: 5 }))));
    const places = plain(await invoke("scan_places_cmd"));
    assert.ok(Array.isArray(places.quick) && Array.isArray(places.full));
    const status = plain(await invoke("signature_status_cmd"));
    assert.ok("total" in status && "last_checked_at" in status);
});

test("the state flags in the address pick what the commands return", async () => {
    const quick = async search => plain(await load(search).__TAURI__.core.invoke("scan_quick_cmd"));
    assert.ok((await quick("?state=results")).findings.length > 0);
    assert.equal((await quick("?state=clean")).findings.length, 0);
    assert.equal((await quick("?state=stopped")).stop_reason, "cancelled");
    const helper = async search => plain(await load(search).__TAURI__.core.invoke("helper_status_cmd"));
    assert.equal((await helper("?state=blocking-on")).running, true);
    assert.equal((await helper("?state=blocking-unsupported")).supported, false);
    assert.equal((await helper("")).running, false);
});

test("blocking and unblocking a domain changes the list the stand-in returns", async () => {
    const { invoke } = load().__TAURI__.core;
    const before = plain(await invoke("list_blocked_domains_cmd")).length;
    await invoke("block_domain_cmd", { domain: "new.example" });
    assert.equal(plain(await invoke("list_blocked_domains_cmd")).length, before + 1);
    await invoke("unblock_domain_cmd", { domain: "new.example" });
    assert.equal(plain(await invoke("list_blocked_domains_cmd")).length, before);
});

test("a scan in the scanning state reports progress and ends only when it is cancelled", async () => {
    const { __TAURI__ } = load("?state=scanning");
    const seen = [];
    await __TAURI__.event.listen("scan-progress", event => seen.push(event.payload));
    let finished = false;
    const scan = __TAURI__.core.invoke("scan_quick_cmd").then(report => { finished = true; return report; });
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(finished, false, "the scan ended by itself");
    assert.ok(seen.length > 0 && typeof seen[0].scanned === "number");
    await __TAURI__.core.invoke("cancel_scan_cmd");
    const ended = await Promise.race([scan, new Promise(resolve => setTimeout(() => resolve("still running"), 200))]);
    assert.notEqual(ended, "still running", "cancelling did not end the scan");
    assert.equal(plain(ended).stop_reason, "cancelled");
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

test("the harness files contain no em dash or en dash", () => {
    for (const file of ["fixtures.js", "stub.js"]) {
        assert.ok(!/[\u2013\u2014]/.test(text(`../preview/${file}`)), `${file} contains a dash`);
    }
});

// --- the preview page ---

const srcPage = text("../src/index.html");
const previewPage = () => text("../preview/index.html");

test("the preview page links the same stylesheets as the app, in the same order, from ../src", () => {
    const sheets = html => [...html.matchAll(/<link\s+rel="stylesheet"\s+href="([^"]+)"/g)].map(m => m[1]);
    assert.deepEqual(sheets(previewPage()), sheets(srcPage).map(name => `../src/${name}`));
});

test("the loader takes the page and its script list from ../src/index.html, so it cannot drift", () => {
    const loader = text("../preview/preview.js");
    assert.match(loader, /fetch\("\.\.\/src\/index\.html"\)/);
    for (const script of [...srcPage.matchAll(/<script\s+src="([^"]+)"/g)].map(m => m[1])) {
        assert.ok(!loader.includes(script), `preview.js names ${script}; it should read the list from the page`);
    }
    assert.match(previewPage(), /<script src="preview\.js"><\/script>/);
});

test("the README names the flags the stand-in understands", () => {
    const readme = text("../preview/README.md");
    const stub = text("../preview/stub.js");
    const flags = ["results", "clean", "stopped", "scanning", "scan-error", "no-places", "file-clean", "file-suspicious", "blocking-on", "blocking-unsupported", "key-saved", "key-env", "sync-failed", "sync-cooldown", "first-run", "history-empty", "enable-fails", "enable-unavailable", "block-fails"];
    for (const flag of flags) {
        assert.ok(readme.includes(`\`${flag}\``), `README does not mention ${flag}`);
    }
    assert.ok(/python -m http\.server/.test(readme), "README does not say how to serve the folder");
    assert.ok(!/[\u2013\u2014]/.test(readme + text("../preview/preview.js") + previewPage()));
    assert.ok(stub.includes("blocking-unsupported"), "the flag list in this test is out of date");
});

// --- the Scan screen's states ---

test("a single-file check answers malicious by default, and clean or suspicious with a flag", async () => {
    const verdict = async search => plain(await load(search).__TAURI__.core.invoke("scan_file_cmd", { path: "C:\\x\\a.exe" })).verdict;
    assert.equal(await verdict(""), "Malicious");
    assert.equal(await verdict("?state=file-clean"), "Clean");
    assert.equal(await verdict("?state=file-suspicious"), "Suspicious");
});

test("a checked file keeps the name of the file that was asked about", async () => {
    const result = plain(await load("?state=file-clean").__TAURI__.core.invoke("scan_file_cmd", { path: "C:\\x\\notes.txt" }));
    assert.equal(result.file_name, "notes.txt");
    assert.deepEqual(result.contributions, [], "a clean file has no reasons");
});

test("the scan-error flag makes every scan command fail with the already-running text", async () => {
    const { invoke } = load("?state=scan-error").__TAURI__.core;
    for (const command of ["scan_quick_cmd", "scan_full_cmd", "scan_folder_cmd", "scan_selected_cmd"]) {
        await assert.rejects(() => invoke(command, {}), /A scan is already running\./, command);
    }
});

test("the no-places flag gives empty place lists, and the lists are full otherwise", async () => {
    const places = async search => plain(await load(search).__TAURI__.core.invoke("scan_places_cmd"));
    const none = await places("?state=no-places");
    assert.deepEqual([none.quick.length, none.full.length], [0, 0]);
    const some = await places("");
    assert.ok(some.quick.length >= 5 && some.full.length > some.quick.length);
});

test("the folder dialog answers a different folder each time, and the file dialog answers one file", async () => {
    const { dialog } = load().__TAURI__;
    const first = await dialog.open({ directory: true, multiple: false });
    const second = await dialog.open({ directory: true, multiple: false });
    assert.ok(first && second && first !== second);
    const many = new Set();
    for (let i = 0; i < 8; i += 1) many.add(await dialog.open({ directory: true }));
    assert.ok(many.size >= 3, "it cycles through several folders");
    assert.match(await dialog.open({ directory: false, multiple: false }), /\.exe$/);
});

test("the flags for the three views change what the stand-in answers", async () => {
    const call = (flag, command) => load(`?state=${flag}`).__TAURI__.core.invoke(command, { domain: "a.example" });
    assert.equal(plain(await call("history-empty", "recent_scans_cmd")).length, 0);
    await assert.rejects(() => call("enable-fails", "enable_blocking_cmd"), /cancelled/);
    await assert.rejects(() => call("enable-unavailable", "enable_blocking_cmd"), /could not be obtained/);
    await assert.rejects(() => call("block-fails", "block_domain_cmd"), /helper-unreachable:/);
    const rows = plain(await call("results", "recent_scans_cmd"));
    assert.equal(rows.length, 8);
    assert.ok(rows.every(r => r.sha256.length === 64));
});

test("the preview can show the page at 125% text, and its README says how", () => {
    assert.match(text("../preview/preview.js"), /searchParams\.get\("scale"\)|get\("scale"\)/);
    assert.match(text("../preview/preview.js"), /documentElement\.style\.fontSize/);
    assert.match(text("../preview/README.md"), /\?scale=125/);
    assert.match(text("../preview/README.md"), /720/);
});
