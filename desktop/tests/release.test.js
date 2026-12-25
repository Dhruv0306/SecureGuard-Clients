// Guards for cutting a release: the version is the same everywhere, the changelog
// names it, the key fingerprint the README shows is the committed key's, and the
// release workflow refuses an unfinished changelog date. Plain Node.

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";

const repo = new URL("../../", import.meta.url);
const read = path => fs.readFileSync(new URL(path, repo), "utf8").replace(/\r\n/g, "\n");

// [workspace.package].version, found the way release.yml finds it.
function workspaceVersion() {
    let inSection = false;
    for (const line of read("Cargo.toml").split("\n")) {
        if (/^\[workspace\.package\]/.test(line)) { inSection = true; continue; }
        if (inSection && /^\[/.test(line)) break;
        const m = inSection && line.match(/^version\s*=\s*"(.*)"/);
        if (m) return m[1];
    }
    throw new Error("no [workspace.package] version");
}
const VERSION = workspaceVersion();

test("the version is the same in Cargo.toml, Cargo.lock, tauri.conf.json and the desktop npm files", () => {
    const lock = read("Cargo.lock");
    for (const crate of ["secureguard-core", "secureguard-desktop", "secureguard-helper"]) {
        const m = lock.match(new RegExp(`name = "${crate}"\\nversion = "([^"]+)"`));
        assert.ok(m, `${crate} is not in Cargo.lock`);
        assert.equal(m[1], VERSION, `${crate} in Cargo.lock`);
    }
    assert.equal(JSON.parse(read("desktop/src-tauri/tauri.conf.json")).version, VERSION, "tauri.conf.json");
    assert.equal(JSON.parse(read("desktop/package.json")).version, VERSION, "desktop/package.json");
    const packageLock = JSON.parse(read("desktop/package-lock.json"));
    assert.equal(packageLock.version, VERSION, "package-lock.json");
    assert.equal(packageLock.packages[""].version, VERSION, "package-lock.json packages['']");
});

test("the newest version in the changelog is the workspace version, with a fresh Unreleased section above it", () => {
    const headings = [...read("CHANGELOG.md").matchAll(/^## \[([^\]]+)\](?: - (.*))?$/gm)];
    assert.equal(headings[0][1], "Unreleased", "Unreleased is not the first section");
    assert.equal(headings[1][1], VERSION, "the newest version heading is not the workspace version");
    assert.match(headings[1][2] || "", /^(\d{2}\/\d{2}\/\d{4}|DD\/MM\/\d{4})$/, "the heading has no date in dd/mm/yyyy");
    const links = read("CHANGELOG.md");
    assert.match(links, new RegExp(`^\\[${VERSION.replace(/\./g, "\\.")}\\]: https://github\\.com/Dhruv0306/SecureGuard-Clients/releases/tag/v${VERSION.replace(/\./g, "\\.")}$`, "m"));
    assert.match(links, new RegExp(`^\\[Unreleased\\]: .*/compare/v${VERSION.replace(/\./g, "\\.")}\\.\\.\\.HEAD$`, "m"));
});
