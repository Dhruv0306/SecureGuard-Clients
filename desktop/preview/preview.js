// Runs the real page in a browser: copies the body of ../src/index.html into
// this page, loads the sample data and the Tauri stand-in, then loads the
// page's own scripts in the order index.html lists them. Nothing here names
// those scripts, so a change to the page needs no change here.

(async function () {
    const here = name => new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = name;
        script.onload = resolve;
        script.onerror = () => reject(new Error(`could not load ${name}`));
        document.body.appendChild(script);
    });

    // ?theme=dark or ?theme=light forces a theme; without it the page follows the system.
    const theme = new URLSearchParams(location.search).get("theme");
    if (["light", "dark"].includes(theme)) document.documentElement.setAttribute("data-theme", theme);

    // ?scale=125 shows the page with text at 125%, like the Windows text size setting.
    const scale = Number(new URLSearchParams(location.search).get("scale"));
    if (scale >= 100 && scale <= 200) document.documentElement.style.fontSize = `${scale}%`;

    try {
        const response = await fetch("../src/index.html");
        const page = new DOMParser().parseFromString(await response.text(), "text/html");
        const scripts = [...page.querySelectorAll("script[src]")].map(s => s.getAttribute("src"));
        page.querySelectorAll("script").forEach(s => s.remove());
        document.body.innerHTML = page.body.innerHTML;
        for (const name of ["fixtures.js", "stub.js"]) await here(name);
        for (const name of scripts) await here(`../src/${name}`);
    } catch (err) {
        document.body.textContent = `Preview failed: ${err.message}. ` +
            "Serve the desktop folder over http (cd desktop, then python -m http.server 8000) " +
            "and open http://localhost:8000/preview/index.html";
    }
})();
