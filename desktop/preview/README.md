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
| `blocking-on` | The helper is running |
| `blocking-unsupported` | Site blocking is not available here |
| `key-saved` | A key is saved |
| `key-env` | The key comes from the environment |
| `sync-failed` | Sync reports one failed feed |
| `sync-cooldown` | Sync says to wait before the next fetch |
| `first-run` | No signatures yet and never checked |

Blocking a domain, unblocking one, saving or removing the key, and Enable site blocking all work
against the sample data and reset on reload.

## Keeping it honest

`desktop/tests/preview.test.js` fails if a command registered in `main.rs` or called by `main.js` has
no stand-in, so a new command cannot be forgotten here.
