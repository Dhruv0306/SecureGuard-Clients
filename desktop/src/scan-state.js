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

    // Whether the Scan button works: nothing is running and something is selected.
    function canScan(state) {
        if (running(state)) {
            return false;
        }
        return state.mode === "quick" ? state.checked.length > 0 : state.mode === "custom" ? state.folders.length > 0 : true;
    }

    root.ScanState = {
        initial, withPlaces, setMode, togglePlace, addFolder, removeFolder, setRecursive, listFor, canScan,
    };
})(window);
