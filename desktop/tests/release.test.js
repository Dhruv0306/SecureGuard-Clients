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

test("the release workflow refuses a changelog heading whose date is still the placeholder", () => {
    const release = read(".github/workflows/release.yml");
    assert.match(release, /DD\/MM/);
    assert.match(release, /::error::.*date/i);
});

// The fingerprint of the first (public key) packet of an armored OpenPGP key.
function fingerprintOf(armored) {
    const body = armored.split("\n").filter(l => l && !l.startsWith("-----") && !l.includes(":") && !l.startsWith("=")).join("");
    const buf = Buffer.from(body, "base64");
    const tag = buf[0];
    let len, start;
    if (tag & 0x40) {
        const l = buf[1];
        if (l < 192) { len = l; start = 2; }
        else if (l < 224) { len = ((l - 192) << 8) + buf[2] + 192; start = 3; }
        else if (l === 255) { len = buf.readUInt32BE(2); start = 6; }
        else throw new Error("partial length");
    } else {
        const kind = tag & 3;
        if (kind === 0) { len = buf[1]; start = 2; }
        else if (kind === 1) { len = buf.readUInt16BE(1); start = 3; }
        else if (kind === 2) { len = buf.readUInt32BE(1); start = 5; }
        else throw new Error("indefinite length");
    }
    const type = tag & 0x40 ? tag & 0x3f : (tag >> 2) & 0x0f;
    assert.equal(type, 6, "the first packet is not a public key");
    const packet = buf.subarray(start, start + len);
    const hash = crypto.createHash("sha1").update(Buffer.concat([Buffer.from([0x99, len >> 8, len & 255]), packet])).digest("hex").toUpperCase();
    return hash.match(/.{4}/g).join(" ");
}

test("the README and the release notes show the fingerprint of the committed signing key", () => {
    const fingerprint = fingerprintOf(read("docs/secureguard-release-signing-key.pub"));
    assert.match(fingerprint, /^([0-9A-F]{4} ){9}[0-9A-F]{4}$/);
    assert.ok(read("README.md").includes(fingerprint), "README.md does not show the key fingerprint");
    assert.ok(read(".github/workflows/release.yml").includes(fingerprint), "the release notes header does not show the key fingerprint");
    assert.ok(!read("README.md").includes("<KEY_ID>"), "README.md still has the <KEY_ID> placeholder");
    assert.ok(read("README.md").includes(`--recv-keys ${fingerprint.replace(/ /g, "")}`), "the keyserver command should use the full fingerprint");
});

test("the README and the release notes say the Windows installers are not code signed", () => {
    for (const file of ["README.md", ".github/workflows/release.yml"]) {
        const text = read(file);
        assert.match(text, /not code.signed/i, `${file} does not say the installers are not code signed`);
        assert.match(text, /SmartScreen/, `${file} does not mention SmartScreen`);
    }
});

test("the release builds the Windows installers and the .deb and no AppImage, and the changelog says why", () => {
    const targets = JSON.parse(read("desktop/src-tauri/tauri.conf.json")).bundle.targets;
    assert.deepEqual([...targets].sort(), ["deb", "msi", "nsis"]);
    assert.ok(!/AppImage/.test(read(".github/workflows/release.yml").split("Collect the release files")[1] || ""), "the release still collects an AppImage");
    assert.match(read(".github/scripts/check-tauri-config.sh"), /appimage/i, "the release gate does not refuse an AppImage target");
    const log = read("CHANGELOG.md");
    const at = log.indexOf(`## [${VERSION}]`);
    const section = log.slice(at, log.indexOf("\n## [", at + 1));
    const removed = section.slice(section.indexOf("### Removed"), section.indexOf("### Fixed"));
    assert.match(removed, /AppImage/, "the Removed list does not mention the AppImage");
    assert.match(section, /EGL_BAD_PARAMETER/);
    assert.match(section, /Ubuntu 26\.04/);
});
