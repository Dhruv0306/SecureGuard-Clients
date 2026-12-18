// The panel for what a scan checks, in the narrow layout. Below 860px the
// sidebar block is a panel over the results and the bar in the toolbar opens
// it; this holds only the open or closed state and the keyboard and focus
// rules. Above 860px it does nothing and the block is just the sidebar. A
// classic script: it adds `Panel` to `window`.

(function (root) {
    // The same width as the stylesheet's media query (keep them in step).
    const NARROW = "(max-width: 859.98px)";

    // env: doc, matchMedia, and an optional onChange(isOpen).
    function start(env) {
        const { doc } = env;
        const bar = doc.getElementById("sc-targets");
        const side = doc.getElementById("sc-side");
        const scrim = doc.getElementById("sc-scrim");
        const query = env.matchMedia(NARROW);
        let open = false;

        // The bar is a plain box when wide and a button when narrow. Its name
        // comes from what it shows, so it carries no aria-label of its own.
        function describeBar() {
            if (query.matches) {
                bar.setAttribute("role", "button");
                bar.setAttribute("tabindex", "0");
                bar.setAttribute("aria-controls", "sc-side");
                bar.setAttribute("aria-expanded", String(open));
                bar.removeAttribute("aria-label");
            } else {
                for (const name of ["role", "tabindex", "aria-controls", "aria-expanded"]) bar.removeAttribute(name);
            }
        }

        function announce() {
            if (env.onChange) env.onChange(open);
        }

        function show() {
            if (open || !query.matches) return;
            open = true;
            side.classList.add("shown");
            scrim.hidden = false;
            // The panel and the scrim start under the bar, wherever it ended up
            // (larger text makes the toolbar taller).
            if (doc.documentElement && doc.documentElement.style) {
                doc.documentElement.style.setProperty("--panel-top", `${Math.round(bar.getBoundingClientRect().bottom + 8)}px`);
            }
            describeBar();
            const first = Array.from(side.querySelectorAll("button")).find(b => !b.disabled) || side.querySelector("input");
            (first || bar).focus();
            announce();
        }

        function hide(returnFocus) {
            if (!open) return;
            open = false;
            side.classList.remove("shown");
            scrim.hidden = true;
            describeBar();
            if (returnFocus) bar.focus();
            announce();
        }

        const toggle = () => (open ? hide(true) : show());
        const inside = node => node === bar || side.contains(node);

        bar.addEventListener("click", toggle);
        bar.addEventListener("keydown", event => {
            if (!query.matches || (event.key !== "Enter" && event.key !== " ")) return;
            event.preventDefault(); // a space would scroll the page
            toggle();
        });
        doc.addEventListener("keydown", event => {
            if (open && event.key === "Escape") hide(true);
        });
        scrim.addEventListener("click", () => hide(true));
        // The scrim makes the panel look modal, so leaving it by keyboard closes
        // it. A null target (a redraw, or the window losing focus) does not.
        for (const part of [bar, side]) {
            part.addEventListener("focusout", event => {
                if (open && event.relatedTarget && !inside(event.relatedTarget)) hide(false);
            });
        }
        const crossed = () => {
            hide(false);
            describeBar();
        };
        if (query.addEventListener) query.addEventListener("change", crossed);
        else query.addListener(crossed);

        describeBar();
        return { open: show, close: hide, isOpen: () => open };
    }

    root.Panel = { start };
})(window);
