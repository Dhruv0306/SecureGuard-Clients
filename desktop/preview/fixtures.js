// Sample data for the preview harness. Shapes follow what the Rust commands
// return (ScanReport, ScanResult, SyncResult, KeyStatus, HelperStatus), so the
// real page code runs on it unchanged. The people, paths and hashes are made up.
// A classic script: it adds `PreviewFixtures` to `window`.

(function (root) {
    const DOWNLOADS = "C:\\Users\\Meera\\Downloads\\";
    const TEMP = "C:\\Users\\Meera\\AppData\\Local\\Temp\\";

    const finding = (path, name, verdict, score, reasons) => ({
        path,
        result: {
            file_name: name,
            sha256: "9f3a41e07c20d5b81a64f3e9c0127d8b5e6a90f1b3c47d2e8a15f06c9b7c71e0".slice(0, 60) + String(score).padStart(4, "0"),
            verdict,
            score,
            threat_type: null,
            contributions: reasons.map(([reason, points]) => ({ reason, points })),
        },
    });

    const FINDINGS = [
        finding(DOWNLOADS + "invoice_Q3_2026.pdf.exe", "invoice_Q3_2026.pdf.exe", "Malicious", 92,
            [["EXTENSION_MASQUERADE", 40], ["HIGH_ENTROPY_EXECUTABLE", 30], ["Known malware signature detected", 22]]),
        finding(TEMP + "7zS8A41.tmp", "setup.dll", "Malicious", 78, [["STRONG_CODE_PATTERN", 48], ["YARA-X pattern match: Win32_Stealer_Generic", 30]]),
        finding(DOWNLOADS + "KMSpico_portable.zip", "KMSpico_portable.zip", "Suspicious", 41, [["ZIP_CONTAINS_EXECUTABLE_ENTRY", 41]]),
        finding(TEMP + "nsd3F2.tmp", "inst.exe", "Suspicious", 34, [["HIGH_ENTROPY_EXECUTABLE", 34]]),
        finding("C:\\Users\\Meera\\Documents\\old-macro-backup.xlsm", "old-macro-backup.xlsm", "Suspicious", 29, [["WEAK_CODE_PATTERN", 29]]),
    ];

    const parseFlags = search => new Set(String(search || "").replace(/^\?/, "").split("&")
        .filter(part => part.startsWith("state=")).flatMap(part => part.slice(6).split(",")).filter(Boolean));

    function report(flags) {
        const clean = flags.has("clean");
        const stopped = flags.has("stopped");
        const findings = clean ? [] : stopped ? FINDINGS.slice(0, 3) : FINDINGS.slice();
        const count = verdict => findings.filter(f => f.result.verdict === verdict).length;
        return {
            findings,
            scanned: stopped ? 8317 : 14209,
            clean: (stopped ? 8317 : 14209) - findings.length,
            suspicious: count("Suspicious"),
            malicious: count("Malicious"),
            skipped_excluded: 200, skipped_too_large: 5, skipped_links_or_special: 3, unreadable_files: 2, unreadable_dirs: 1,
            reused_results: 0,
            stop_reason: stopped ? "cancelled" : "completed",
            elapsed_ms: clean ? 41000 : 38250,
        };
    }

    const hash = seed => seed.repeat(8).slice(0, 64);
    const clean = (file_name, seed, score) => ({ file_name, sha256: hash(seed), verdict: "Clean", score, threat_type: null, contributions: [] });
    const recent = flags => flags && flags.has("history-empty") ? [] : [
        ...FINDINGS.map(f => ({ ...f.result, contributions: [] })),
        clean("setup_v4.2.1.exe", "d41a07c3", 3),
        clean("budget-2026.xlsx", "7c19b04e", 1),
        clean("photo_0412.jpg", "a83e5d71", 0),
    ];

    const quickPlaces = () => [["Downloads", "C:\\Users\\Meera\\Downloads"], ["Desktop", "C:\\Users\\Meera\\Desktop"],
        ["Documents", "C:\\Users\\Meera\\Documents"], ["Temp files", "C:\\Users\\Meera\\AppData\\Local\\Temp"],
        ["Startup", "C:\\Users\\Meera\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"]]
        .map(([label, path]) => ({ label, path }));

    // What checking one file answers: malicious by default, clean or suspicious
    // with a flag. `path` is the file that was asked about.
    function fileResult(flags, path) {
        const name = String(path).split(/[\\/]/).pop();
        if (flags.has("file-clean")) {
            return { file_name: name, sha256: "d41a07c3e92b5f68a0c1d7e43b92f56a8e10d7c4b3a2951f06e8d7c9b0a1f23e", verdict: "Clean", score: 3, threat_type: null, contributions: [] };
        }
        if (flags.has("file-suspicious")) {
            return { ...FINDINGS[2].result, file_name: name };
        }
        return { ...FINDINGS[0].result, file_name: name };
    }

    const places = flags => flags && flags.has("no-places") ? { quick: [], full: [] } : placesAll();

    const placesAll = () => ({
        quick: quickPlaces(),
        full: [...quickPlaces(), { label: "C:", path: "C:\\" }, { label: "D:", path: "D:\\" }],
    });

    const helper = flags => flags.has("blocking-on")
        ? { running: true, supported: true, reason: "" }
        : flags.has("blocking-unsupported")
            ? { running: false, supported: false, reason: "Site blocking is not available for this installation." }
            : { running: false, supported: true, reason: "" };

    const keyStatus = (flags, saved) => saved || flags.has("key-saved")
        ? { configured: true, saved: true, source: "settings" }
        : flags.has("key-env") ? { configured: true, saved: false, source: "environment" }
            : { configured: false, saved: false, source: "none" };

    const sync = flags => flags.has("sync-failed")
        ? { new_signatures: 0, total_signatures: 48731, feed_errors: ["MalwareBazaar: could not reach the server"], retry_after_secs: null }
        : flags.has("sync-cooldown")
            ? { new_signatures: 0, total_signatures: 48731, feed_errors: [], retry_after_secs: 240 }
            : { new_signatures: 214, total_signatures: 48731, feed_errors: [], retry_after_secs: null };

    const signatureStatus = flags => flags.has("first-run")
        ? { total: 0, last_checked_at: null }
        : { total: 48731, last_checked_at: 1794420120 };

    root.PreviewFixtures = {
        FINDINGS, parseFlags, report, recent, places, fileResult, helper, keyStatus, sync, signatureStatus,
        domains: () => ["login-verify-account.example", "cdn-payload-host.example", "track.adfarm-eu.example"],
    };
})(window);
