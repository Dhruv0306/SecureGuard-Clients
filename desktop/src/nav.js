// Shows one view of the page at a time. Each view is a section marked
// data-view="scan|history|blocking|signatures", each navigation link carries
// data-nav with the same name, and the URL hash (#history) picks the view.
// A classic script: it adds `Nav` to `window` and needs `ViewModel`
// (view-model.js, which does the hash parsing) loaded first.

(function (root) {
    // Hides every view but `view` and marks its link as the current page. An
    // element marked data-view-only="scan" (the scan controls in the toolbar
    // and sidebar) is shown only while that view is showing.
    function applyView(doc, view) {
        for (const section of doc.querySelectorAll("[data-view]")) {
            section.hidden = section.getAttribute("data-view") !== view;
        }
        for (const el of doc.querySelectorAll("[data-view-only]")) {
            el.hidden = el.getAttribute("data-view-only") !== view;
        }
        for (const link of doc.querySelectorAll("[data-nav]")) {
            if (link.getAttribute("data-nav") === view) {
                link.setAttribute("aria-current", "page");
            } else {
                link.removeAttribute("aria-current");
            }
        }
    }

    // Applies the view named in the hash now and again whenever it changes.
    function start(win) {
        const show = () => applyView(win.document, root.ViewModel.viewFromHash(win.location.hash));
        show();
        win.addEventListener("hashchange", show);
    }

    root.Nav = { applyView, start };
})(window);
