# Preview harness

Runs the real page (`../src`) in a browser with made-up data, so each screen can be looked at or
screenshotted without building the app. It is not part of the app: `frontendDist` is `../src`, so this
folder is never bundled.

## Run

```
cd desktop
python -m http.server 8000
```

Open `http://localhost:8000/preview/index.html`. A page opened as a file cannot load `../src`, so it
needs the server.

## Pick a screen and a state

The view is the page's own hash: `#scan`, `#history`, `#blocking`, `#signatures`. What the commands
return is set by flags in `?state=`, separated by commas, for example
`preview/index.html?state=clean,blocking-on#blocking`.

| Flag | Effect |
|---|---|
| `results` | A scan finds five files (the default) |
| `clean` | A scan finds nothing |
| `stopped` | A scan ends early with three findings |
| `scanning` | A scan reports progress and runs until Cancel |
| `scan-error` | Every scan fails with "A scan is already running." |
| `no-places` | The folder lists are empty |
| `file-clean` | Checking one file answers Clean |
| `file-suspicious` | Checking one file answers Worth a look (the default is Likely malicious) |
| `blocking-on` | The helper is running |
| `blocking-unsupported` | Site blocking is not available here |
| `key-saved` | A key is saved |
| `key-env` | The key comes from the environment |
| `sync-failed` | Sync reports one failed feed |
| `sync-cooldown` | Sync says to wait before the next fetch |
| `first-run` | No signatures yet and never checked |
| `history-empty` | History has no saved results |
| `enable-fails` | Enable site blocking is declined |
| `enable-unavailable` | Approval cannot be obtained |
| `block-fails` | Block fails because the helper is not running |

The folder dialog answers a different folder each time (Pictures, Work, Videos, then round again) and
the file dialog answers one file, so Custom can hold several folders.

Blocking a domain, unblocking one, saving or removing the key, and Enable site blocking all work
against the sample data and reset on reload.

## Keeping it honest

`desktop/tests/preview.test.js` fails if a command registered in `main.rs` or called by `main.js` has
no stand-in, so a new command cannot be forgotten here.

## Sizes and text size

The width classes are the browser window's own width, so to see the narrow layout open the page in a
window 720 pixels wide (the app's minimum) or make the browser narrower than 860 pixels. `?theme=dark` (or `?theme=light`) forces a theme; without it the page follows the
system setting. `?scale=125`
shows the text at 125%, as the Windows text size setting does; it can be combined with `?state=`, for
example `preview/index.html?scale=125&state=results#scan` in a 720 pixel window.

## Screenshots

`screenshot.py` makes the images in `docs/images/` from this preview, in WebKit at 2x, with the sample data (no
real file name or path). From the repository root:

```
xvfb-run -a -s "-screen 0 2400x1800x24" python3 desktop/preview/screenshot.py [--theme light|dark] [name ...]
```

With no names it makes all 13 shots in both themes, 26 images (`name.png` and `name-dark.png`). It needs `python3-gi`, `python3-gi-cairo`, `gir1.2-webkit2-4.1` and `xvfb` (apt), and
Pillow to make the PNGs smaller. Linux only.
