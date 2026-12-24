"""Makes the screenshots in docs/images from the preview, in WebKit (the engine Tauri uses on Linux).

Run from the repository root, inside a virtual display:

    xvfb-run -a -s "-screen 0 2400x1800x24" python3 desktop/preview/screenshot.py [name ...]

With no names it makes every shot, in both themes (26 images): the light ones are `name.png` and the dark ones
`name-dark.png`. `--theme light` or `--theme dark` makes one theme only. Each is rendered at 2x from the preview's
sample data, so no real file name or path appears. Needs python3-gi, python3-gi-cairo, gir1.2-webkit2-4.1 and xvfb (apt), and Pillow if you want
the PNGs made smaller. Linux only; the app itself runs on WebView2 on Windows, whose text is drawn a little
differently.
"""

import functools
import http.server
import os
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
DESKTOP = os.path.dirname(HERE)
OUT = os.path.join(os.path.dirname(DESKTOP), "docs", "images")
SCALE = 2

# name, address after preview/index.html, width, height, CSS selectors to click in turn ("|" between them)
SHOTS = [
    ("scan-idle", "#scan", 1000, 700, ""),
    ("scan-scanning", "?state=scanning#scan", 1000, 700, "#sc-go"),
    ("scan-results", "?state=results#scan", 1000, 700, "#sc-go"),
    ("scan-results-open", "?state=results#scan", 1000, 700, "#sc-go|.row-head"),
    ("scan-clean", "?state=clean#scan", 1000, 700, "#sc-go"),
    ("scan-file-check", "?state=file-suspicious#scan", 1000, 700, "[data-mode=custom]|[data-action=pick-file]"),
    ("scan-custom", "#scan", 1000, 700, "[data-mode=custom]"),
    ("history", "#history", 1000, 700, ""),
    ("blocking-on", "?state=blocking-on#blocking", 1000, 700, ""),
    ("blocking-off", "#blocking", 1000, 700, ""),
    ("signatures", "?state=key-saved#signatures", 1000, 700, ""),
    ("narrow-results", "?state=results#scan", 720, 480, "#sc-go"),
    ("narrow-panel", "?state=results#scan", 720, 480, "#sc-go|#sc-targets"),
]


def with_theme(address, theme):
    """Adds ?theme=... to the address (before the #view), so a shot never depends on the system setting."""
    base, _, view = address.partition("#")
    base += ("&" if base.startswith("?") else "?") + "theme=%s" % theme
    return base + ("#" + view if view else "")


def picture(name, theme):
    return os.path.join(OUT, name + ("-dark" if theme == "dark" else "") + ".png")


def render(name, theme):
    """Renders one shot in this process. WebKit is imported here so listing the shots needs no GTK."""
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    from gi.repository import Gtk, WebKit2, GLib

    shot = next(s for s in SHOTS if s[0] == name)
    _, address, width, height, clicks = shot
    address = with_theme(address, theme)
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    handler = functools.partial(Quiet, directory=DESKTOP)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/preview/index.html{address}"

    window = Gtk.OffscreenWindow()
    window.set_default_size(width * SCALE, height * SCALE)
    view = WebKit2.WebView()
    view.set_zoom_level(SCALE)
    window.add(view)
    window.show_all()
    window.set_size_request(width * SCALE, height * SCALE)
    path = picture(name, theme)
    armed = []

    def snap():
        def done(v, result):
            v.get_snapshot_finish(result).write_to_png(path)
            Gtk.main_quit()
        view.get_snapshot(WebKit2.SnapshotRegion.VISIBLE, WebKit2.SnapshotOptions.NONE, None, done)
        return False

    def act():
        if clicks:
            script = ("(async () => { for (const sel of %r.split('|')) { const el = document.querySelector(sel);"
                      " if (el) el.click(); await new Promise(r => setTimeout(r, 400)); } })()") % clicks
            view.run_javascript(script, None, None, None)
        GLib.timeout_add(2600, snap)  # let the clicks, fonts and animations settle
        return False

    def loaded(v, event):
        if event == WebKit2.LoadEvent.FINISHED and (v.get_uri() or "").startswith("http") and not armed:
            armed.append(True)
            GLib.timeout_add(1800, act)

    view.connect("load-changed", loaded)
    view.load_uri(url)
    Gtk.main()


def shrink(path):
    """Fewer colours make the PNG much smaller and the text still looks the same. Skipped without Pillow."""
    try:
        from PIL import Image
    except ImportError:
        return
    image = Image.open(path).convert("RGB")
    image.quantize(colors=96, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(path, optimize=True)


def main(args):
    os.makedirs(OUT, exist_ok=True)
    known = [s[0] for s in SHOTS]
    if len(args) == 3 and args[0] == "--one":
        render(args[1], args[2])
        return
    themes = ["light", "dark"]
    if args[:1] == ["--theme"]:
        if len(args) < 2 or args[1] not in themes:
            sys.exit("--theme takes light or dark")
        themes, args = [args[1]], args[2:]
    for name in args or known:
        if name not in known:
            sys.exit(f"unknown shot {name}; the shots are: {', '.join(known)}")
        for theme in themes:
            subprocess.run([sys.executable, os.path.abspath(__file__), "--one", name, theme], check=True)
            shrink(picture(name, theme))
            print("wrote", os.path.relpath(picture(name, theme), os.path.dirname(DESKTOP)))


if __name__ == "__main__":
    main(sys.argv[1:])
