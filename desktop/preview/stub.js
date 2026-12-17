// A stand-in for the Tauri bridge (window.__TAURI__), so the real page can run
// in a browser with sample data. Load fixtures.js first. What the commands
// return is chosen by flags in the address: ?state=results,blocking-on. The
// flags are results (default), clean, stopped, scanning (a scan that runs until
// cancelled), blocking-on, blocking-unsupported, key-saved, key-env,
// sync-failed, sync-cooldown, first-run,
// history-empty, enable-fails, enable-unavailable and block-fails. The view is picked by the page's
// own hash, for example #history.

(function (root) {
    const F = root.PreviewFixtures;
    const flags = F.parseFlags(root.location && root.location.search);

    let domains = F.domains();
    let keySaved = false;
    let finishScan = null;
    const handlers = {};
    const FOLDERS = ["C:\\Users\\Meera\\Pictures", "D:\\Work", "C:\\Users\\Meera\\Videos"];
    const FILE = "C:\\Users\\Meera\\Downloads\\invoice_Q3_2026.pdf.exe";
    let nextFolder = 0;

    const emit = (name, payload) => (handlers[name] || []).forEach(fn => fn({ payload }));

    function progress() {
        emit("scan-progress", {
            current_dir: "C:\\Users\\Meera\\Downloads",
            scanned: 4210,
            findings: 2,
            new_findings: F.FINDINGS.slice(0, 2),
        });
    }

    function scan() {
        if (flags.has("scan-error")) {
            return Promise.reject("A scan is already running.");
        }
        progress();
        if (flags.has("scanning")) {
            return new Promise(resolve => { finishScan = resolve; });
        }
        return Promise.resolve(F.report(flags));
    }

    const commands = {
        scan_file_cmd: async args => F.fileResult(flags, args.path),
        scan_folder_cmd: scan,
        scan_selected_cmd: scan,
        scan_quick_cmd: scan,
        scan_full_cmd: scan,
        scan_places_cmd: async () => F.places(flags),
        cancel_scan_cmd: async () => {
            const running = finishScan !== null;
            if (running) {
                finishScan(F.report(new Set(["stopped"])));
                finishScan = null;
            }
            return running;
        },
        exit_app_cmd: async () => null,
        recent_scans_cmd: async () => F.recent(flags),
        sync_signatures_cmd: async () => F.sync(flags),
        signature_status_cmd: async () => F.signatureStatus(flags),
        auth_key_status_cmd: async () => F.keyStatus(flags, keySaved),
        save_auth_key_cmd: async () => {
            keySaved = true;
            return F.keyStatus(flags, keySaved);
        },
        clear_auth_key_cmd: async () => {
            keySaved = false;
            return F.keyStatus(new Set(), false);
        },
        block_domain_cmd: async args => {
            if (flags.has("block-fails")) throw "helper-unreachable: preview";
            const name = String(args.domain).trim().toLowerCase();
            if (name && !domains.includes(name)) domains = [...domains, name];
            return null;
        },
        unblock_domain_cmd: async args => {
            domains = domains.filter(d => d !== args.domain);
            return null;
        },
        list_blocked_domains_cmd: async () => domains.slice(),
        helper_status_cmd: async () => F.helper(flags),
        enable_blocking_cmd: async () => {
            if (flags.has("enable-fails")) throw "Approval was cancelled, so site blocking was not turned on.";
            if (flags.has("enable-unavailable")) {
                throw "Administrator approval could not be obtained. Your account may not be allowed to approve it, " +
                    "or the desktop has no authentication agent running.";
            }
            flags.add("blocking-on");
            return null;
        },
    };

    root.__TAURI__ = {
        core: {
            commands: Object.keys(commands),
            invoke: (name, args) => {
                if (!(name in commands)) return Promise.reject(`unknown command ${name}`);
                return commands[name](args || {});
            },
        },
        event: {
            listen: async (name, fn) => {
                (handlers[name] ||= []).push(fn);
                return () => { handlers[name] = (handlers[name] || []).filter(h => h !== fn); };
            },
        },
        dialog: {
            // A different folder each time, so Custom can hold several; one file.
            open: async options => (options && options.directory ? FOLDERS[nextFolder++ % FOLDERS.length] : FILE),
            confirm: async () => true,
        },
    };
})(window);
