// The Scan screen's state and the changes to it, as plain functions: no DOM and
// no Tauri, so they can be checked with Node (desktop/tests/scan-state.test.js).
// Every function returns a new state and leaves the one it was given alone. A
// classic script: it adds `ScanState` to `window`.

(function (root) {
    const MODES = ["quick", "full", "custom"];

    function initial() {
        return {
            mode: "quick",
            places: { quick: [], full: [] },
            checked: [],
            folders: [],
            recursive: true,
            busy: false,
            phase: "idle",
        };
    }

    const running = state => state.phase === "scanning";

    // Takes the places a scan covers (from scan_places_cmd). Every new Quick
    // place starts ticked; a place that was unticked stays unticked.
    function withPlaces(state, places) {
        const quick = (places && places.quick) || [];
        const known = new Set(state.places.quick.map(place => place.path));
        const wasTicked = new Set(state.checked);
        const checked = quick
            .filter(place => (known.has(place.path) ? wasTicked.has(place.path) : true))
            .map(place => place.path);
        return { ...state, places: { quick, full: (places && places.full) || [] }, checked };
    }

    function setMode(state, mode) {
        return MODES.includes(mode) && !running(state) ? { ...state, mode } : state;
    }

    // Ticks or unticks a Quick place. The ticked list stays in the order of the
    // places, so the toolbar text and the scan follow the list, not the clicks.
    function togglePlace(state, path) {
        if (running(state) || !state.places.quick.some(place => place.path === path)) {
            return state;
        }
        const ticked = new Set(state.checked);
        if (ticked.has(path)) {
            ticked.delete(path);
        } else {
            ticked.add(path);
        }
        return { ...state, checked: state.places.quick.map(place => place.path).filter(p => ticked.has(p)) };
    }

    function addFolder(state, path) {
        if (running(state) || typeof path !== "string" || path === "" || state.folders.includes(path)) {
            return state;
        }
        return { ...state, folders: [...state.folders, path] };
    }

    function removeFolder(state, path) {
        if (running(state) || !state.folders.includes(path)) {
            return state;
        }
        return { ...state, folders: state.folders.filter(folder => folder !== path) };
    }

    function setRecursive(state, recursive) {
        return running(state) ? state : { ...state, recursive: Boolean(recursive) };
    }

    // The places shown in the sidebar for the current mode.
    function listFor(state) {
        return state.mode === "quick" ? state.places.quick : state.mode === "full" ? state.places.full : [];
    }

    // Something else is busy (a signature sync): no scan can start until it ends.
    function setBusy(state, busy) {
        return { ...state, busy: Boolean(busy) };
    }

    // Whether the Scan button works: nothing is running or busy and something is selected.
    function canScan(state) {
        if (running(state) || state.busy) {
            return false;
        }
        return state.mode === "quick" ? state.checked.length > 0 : state.mode === "custom" ? state.folders.length > 0 : true;
    }

    function withStatus(state, status) {
        return { ...state, status: status || null };
    }

    const KIND = { quick: "Quick scan", full: "Full scan", custom: "Custom scan" };

    // The places a scan covers, for matching findings to places: the ticked Quick
    // places, everything Full covers, or the Custom folders with short labels.
    function scopePlaces(state) {
        if (state.mode === "quick") {
            return state.places.quick.filter(place => state.checked.includes(place.path));
        }
        if (state.mode === "full") {
            return state.places.full;
        }
        return state.folders.map(path => ({ path, label: root.ViewModel.shortFolder(path) }));
    }

    // Starts a scan: clears the last result and the filter, and remembers what is
    // being scanned so the result still makes sense if the mode changes later.
    function startScan(state) {
        if (!canScan(state)) {
            return state;
        }
        return {
            ...state,
            phase: "scanning",
            live: [],
            progress: null,
            report: null,
            fileResult: null,
            error: "",
            filePath: "",
            cancelling: false,
            filter: "all",
            openRow: null,
            scope: { mode: state.mode, places: scopePlaces(state) },
        };
    }

    // Adds what the scan has found so far, each finding once, and keeps the numbers.
    function progress(state, payload) {
        if (!running(state)) {
            return state;
        }
        const seen = new Set(state.live.map(finding => finding.path));
        const fresh = ((payload && payload.new_findings) || []).filter(finding => !seen.has(finding.path));
        return { ...state, progress: payload, live: [...state.live, ...fresh] };
    }

    function finish(state, report) {
        return { ...state, phase: "done", report, live: [], progress: null, cancelling: false };
    }

    function fail(state, text) {
        return { ...state, phase: "error", error: text, progress: null, cancelling: false };
    }

    // A single-file result; `path` is the file that was checked, for the toolbar.
    function showFile(state, result, path) {
        return { ...state, phase: "file", fileResult: result, filePath: path || "", progress: null, cancelling: false };
    }

    // The person asked to cancel the running scan; it ends when the command returns.
    function requestCancel(state) {
        return running(state) ? { ...state, cancelling: true } : state;
    }

    const setFilter = (state, key) => ({ ...state, filter: key });

    // One row is open at a time; opening the open one closes it.
    const toggleRow = (state, key) => ({ ...state, openRow: state.openRow === key ? null : key });

    function findingsOf(state) {
        return state.phase === "scanning" ? state.live : state.phase === "done" && state.report ? state.report.findings : [];
    }

    const scopeOf = state => (state.scope ? state.scope.places : []);

    function chips(state) {
        return root.ViewModel.placeChips(findingsOf(state), scopeOf(state));
    }

    // The rows to draw: the filtered findings in list order, as row models with
    // an `open` flag.
    function rows(state) {
        const VM = root.ViewModel;
        const shown = VM.orderedFindings(VM.filterFindings(findingsOf(state), scopeOf(state), state.filter));
        return shown.map(finding => ({ ...VM.findingRowModel(finding, scopeOf(state)), open: finding.path === state.openRow }));
    }

    // What ViewModel.summarySentence needs for the phase the screen is in.
    function summaryInput(state, now) {
        const VM = root.ViewModel;
        const mode = state.phase === "done" && state.scope ? state.scope.mode : state.mode;
        const folders = state.mode === "quick" ? state.checked.length : state.mode === "full" ? state.places.quick.length : state.folders.length;
        return {
            phase: state.phase,
            mode: state.mode,
            kindLabel: KIND[mode],
            foldersCount: folders,
            drivesCount: Math.max(0, state.places.full.length - state.places.quick.length),
            checkedText: VM.checkedText(state.status ? state.status.last_checked_at : null, now),
            report: state.report,
            progress: state.progress,
            fileResult: state.fileResult,
            error: state.error,
        };
    }

    root.ScanState = {
        initial, withPlaces, withStatus, setBusy, setMode, togglePlace, addFolder, removeFolder, setRecursive, listFor, canScan,
        startScan, progress, finish, fail, showFile, requestCancel, setFilter, toggleRow, chips, rows, summaryInput,
    };
})(window);
