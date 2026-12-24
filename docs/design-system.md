# SecureGuard design system

How the desktop app looks and why. The numbers in this document are checked against the code by
`desktop/tests/docs.test.js`, so a changed colour, size or duration fails the tests until this file is
updated. The code is in `desktop/src/` (`tokens.css`, `shell.css`); `desktop/preview/` shows every screen
with sample data (see "Working with it").

## Colour

Fifteen colours, all defined in `desktop/src/tokens.css` as OKLCH, with hex fallbacks for a browser that
cannot read OKLCH (`@supports not (color: oklch(0 0 0))`). The fallbacks are tested to be within 1/255 of the
OKLCH values. The light theme is the first set; the dark theme follows below.

| Token | OKLCH | Hex fallback | Used for |
|---|---|---|---|
| `--bg` | `oklch(0.984 0.004 340)` | `#fcf9fb` | Page background |
| `--side` | `oklch(0.966 0.007 340)` | `#f7f2f5` | Sidebar, mode switch, the narrow panel |
| `--ink` | `oklch(0.25 0.012 340)` | `#261f23` | Body text, headings, the selected mode |
| `--muted` | `oklch(0.51 0.012 340)` | `#6b6368` | Secondary text, hints, icons, the navigation |
| `--accent` | `oklch(0.5 0.16 345)` | `#9e3378` | Buttons, links, focus ring, the current page, the progress bar |
| `--accent-ink` | `oklch(0.99 0.004 340)` | `#fefbfd` | Text on accent |
| `--tint` | `oklch(0.95 0.025 345)` | `#fce8f2` | The current page link and the chosen chip |
| `--line` | `oklch(0.905 0.008 340)` | `#e3dee1` | Borders and dividers |
| `--bad` | `oklch(0.5 0.17 25)` | `#b02a2d` | Likely malicious: icon, score and word; error icons |
| `--bad-bg` | `oklch(0.968 0.015 25)` | `#fff1ef` | Reserved. No rule uses it today |
| `--sus` | `oklch(0.47 0.1 72)` | `#7d5002` | Worth a look: icon, score and word; the band |
| `--sus-bg` | `oklch(0.962 0.028 85)` | `#fbf2de` | The band behind a stopped or partial scan |
| `--ok` | `oklch(0.45 0.1 152)` | `#1f6538` | Clean: icon, score and word |
| `--field` | `oklch(0.99 0.004 340)` | `#fefbfd` | Fields, the chosen mode button, the bar for what a scan checks, the inside of a checkbox |
| `--scrim` | `oklch(0.24 0.014 340 / 0.3)` | `#241d214d` | The layer that dims the results behind the narrow panel (the hex fallback has an alpha) |

A text colour on its surface must reach WCAG AA (4.5 or more). `tokens.test.js` checks the pairs below, for the
OKLCH values and for the fallbacks.

| Pair | Ratio |
|---|---|
| `--ink` on `--bg` | 15.4 |
| `--ink` on `--side` | 14.6 |
| `--ink` on `--bad-bg` | 14.6 |
| `--ink` on `--sus-bg` | 14.5 |
| `--muted` on `--bg` | 5.6 |
| `--muted` on `--side` | 5.3 |
| `--accent` on `--bg` | 6.3 |
| `--accent` on `--tint` | 5.6 |
| `--accent-ink` on `--accent` | 6.4 |
| `--bad` on `--bg` | 6.2 |
| `--bad` on `--bad-bg` | 5.9 |
| `--sus` on `--bg` | 6.6 |
| `--sus` on `--sus-bg` | 6.2 |
| `--ok` on `--bg` | 6.7 |
| `--ink` on `--field` | 15.7 |
| `--muted` on `--field` | 5.7 |
| `--accent` on `--field` | 6.4 |

Colour is never the only signal. A verdict is shown by shape (cross, triangle, tick), by colour and by a word
(see "Components").

### Dark theme

The app follows the system's light or dark setting: there is no switch in the app. The light values are in
`:root`. The dark values are in `tokens.css` twice, because CSS cannot share a block between a media query
and an attribute: once under `@media (prefers-color-scheme: dark)` (for a root not marked light) and once
under `:root[data-theme="dark"]`. A test fails if the two differ. `data-theme="dark"` or `"light"` on the root
forces a theme; the preview and the screenshot script use it so a picture never depends on the system setting.
`color-scheme: light dark` tells the browser to draw scrollbars and its own controls to match. Browsers without
OKLCH get hex fallbacks for the dark values too.

Same hues as the light theme, with the magenta accent made lighter, the text colour near white and the
surfaces a dark warm grey. The accent text colour flips: `--accent-ink` is dark on the lighter pink.

| Token | OKLCH | Hex fallback | Used for |
|---|---|---|---|
| `--bg` | `oklch(0.19 0.01 340)` | `#171215` | Page background |
| `--side` | `oklch(0.225 0.012 340)` | `#201a1d` | Sidebar, mode switch, the narrow panel |
| `--ink` | `oklch(0.93 0.006 340)` | `#ebe6e9` | Body text, headings |
| `--muted` | `oklch(0.74 0.012 340)` | `#b0a8ad` | Secondary text, hints, icons, the edge of a checkbox |
| `--accent` | `oklch(0.74 0.14 345)` | `#e885bf` | Buttons, links, focus ring, the current page, the progress bar |
| `--accent-ink` | `oklch(0.18 0.01 340)` | `#151013` | Text on accent (dark on the lighter pink) |
| `--tint` | `oklch(0.3 0.05 345)` | `#402334` | The current page link and the chosen chip |
| `--line` | `oklch(0.33 0.012 340)` | `#3a3337` | Borders and dividers |
| `--bad` | `oklch(0.74 0.14 25)` | `#f7857d` | Likely malicious: icon, score and word; error icons |
| `--bad-bg` | `oklch(0.27 0.04 25)` | `#381e1c` | Reserved. No rule uses it today |
| `--sus` | `oklch(0.8 0.11 80)` | `#e3b667` | Worth a look: icon, score and word; the band |
| `--sus-bg` | `oklch(0.28 0.04 85)` | `#322710` | The band behind a stopped or partial scan |
| `--ok` | `oklch(0.76 0.12 152)` | `#72c78b` | Clean: icon, score and word |
| `--field` | `oklch(0.275 0.012 340)` | `#2c2529` | Fields, the chosen mode button, the bar for what a scan checks, the inside of a checkbox (lighter than `--side`, so the chosen mode stands out) |
| `--scrim` | `oklch(0.08 0.01 340 / 0.62)` | `#0301029e` | Dims the results behind the narrow panel; dark and heavier here, because the light scrim would lighten a dark page |

The same text pairs, in the dark theme (all at 4.5 or more; `--muted` on `--field` is also the checkbox edge,
which needs 3):

| Pair | Ratio |
|---|---|
| `--ink` on `--bg` | 15.0 |
| `--ink` on `--side` | 13.9 |
| `--ink` on `--bad-bg` | 12.4 |
| `--ink` on `--sus-bg` | 11.9 |
| `--muted` on `--bg` | 8.0 |
| `--muted` on `--side` | 7.4 |
| `--accent` on `--bg` | 7.5 |
| `--accent` on `--tint` | 5.7 |
| `--accent-ink` on `--accent` | 7.7 |
| `--bad` on `--bg` | 7.6 |
| `--bad` on `--bad-bg` | 6.3 |
| `--sus` on `--bg` | 9.8 |
| `--sus` on `--sus-bg` | 7.8 |
| `--ok` on `--bg` | 9.0 |
| `--ink` on `--field` | 12.1 |
| `--muted` on `--field` | 6.4 |
| `--accent` on `--field` | 6.1 |

## Type

The font is Hanken Grotesk in four weights, bundled in `desktop/src/fonts/` and licensed under the
SIL Open Font License 1.1 (`desktop/src/fonts/OFL.txt`). The stack falls back to `system-ui`, `Segoe UI` and
`sans-serif`. Text is set in rem, never in pixels, so the Windows text size setting scales it. The base is
`0.875rem` with a line height of 1.4 on the body.

| Size | Used for |
|---|---|
| `0.8125rem` | Hints, secondary lines, chips, labels, status lines, mode buttons, the note at the foot of Site blocking |
| `0.875rem` | Small headings inside a result (h3) |
| `1rem` | The brand, section headings, scores, the verdict word |
| `1.5625rem` | The page heading (h1) and the verdict sentence |

| Weight | Used for |
|---|---|
| `400` | The head of a result row |
| `500` | Navigation links, sidebar rows |
| `600` | The current navigation link, mode buttons, text links, file names |
| `700` | Headings, buttons, scores, titles |

## Shape

Controls are rounded by role, with one pixel borders in `--line`.

| Radius | Used for |
|---|---|
| `0.125rem` | The progress bar |
| `0.25rem` | Checkboxes |
| `0.45rem` | Navigation links, mode buttons, sidebar rows |
| `0.55rem` | Buttons, fields, the band |
| `0.6rem` | The mode switch, the bar for what a scan checks, the narrow panel |
| `1rem` | Chips |

## Layout

The page is a column: a toolbar of `3.875rem`, then the shell, a grid of the sidebar (`14.75rem` wide) and the
views. The sidebar holds what a scan checks (Scan only) and, pinned to its foot, the navigation. The views
scroll on their own, so the toolbar and sidebar never move. The brand has a minimum width of `11.25rem`.

Controls are at least `2.25rem` high (36 px); a button is `2.375rem`. This is the target size rule for every
control a person presses: mode buttons, chips, remove buttons, text links, navigation links, options, result
rows and the label around a checkbox.

Below `859.98px` (the window can go down to 720 px) the layout changes, and `panel.js` asks for the same width:

- The toolbar becomes two rows. Row one is the brand, the mode switch and the four navigation icons. Row two is
  the bar for what a scan checks, with a label and a chevron, and the Scan button. The navigation shows icons
  only; each link keeps its name and a tooltip.
- The sidebar block becomes a panel of `18.75rem` that opens under the bar, over a scrim. See "Components".

Rules that hold everywhere: sizes are in rem; colours come only from tokens; nothing is hidden by colour alone;
text is set with `textContent`, never as markup.

## Components

Class names are as in `shell.css`. Every screen is built from these.

**Toolbar (Scan only).** The mode switch `.seg` is a radio group of Quick, Full and Custom: one tab stop, arrow
keys move between modes, the chosen button is `.on`, and the whole switch is `.off` (dimmed, locked) while a scan
runs. The bar `.targets` shows a folder icon and what the scan covers, with the full text in its `title`.
The Scan button `.go` becomes `.go.cancel` (outline) while a scan runs.

**Buttons.** The default `button` is filled with `--accent`, `2.375rem` high, 700 weight; disabled is half
opacity. `.btn2` is the outline version, `.lk` is a text link with a 36 px target, `.lnk` and `.add` are text
buttons with an icon, and `.rm` is the small remove button with a 36 px square target. A press scales a button to
0.97.

**Fields.** Text and password inputs are `2.375rem` high with a `--line` border; the focus ring is the same
2 px `--accent` ring as everywhere. A checkbox is drawn, not native, so it follows the theme: a 2 px edge in `--muted`, `--field` inside, `--accent` when ticked with a tick in `--accent-ink`. It sits in a `.hit` label that makes a 36 px target.

**Sidebar.** `.side-title` heads the block. A place row `.pl` is a button with a tick box; a read-only row
`.ro` (Full scan) has none. `.opt` is a labelled option such as "Include subfolders". The block is `.locked`
(dimmed) while a scan runs.

**Result.** The sentence under the headline is announced politely. Chips `.chip` filter by place, with `.on` for
the chosen one. A result row `.row` has a head `.row-head` (verdict icon, `.name`, `.reason`, `.place`,
`.score`) and opens in place to `.open`, with a list of every reason and `.det`, the path and the SHA-256; one row is
open at a time. The verdict of a single file is `.verd` with `.bad`, `.sus` or `.ok`, a shape, the word in
`.word` and the score in `.s`.

**Status.** The band `#sc-banner` explains a scan that stopped early. The progress bar `.bar` is a thin track
with a segment `.bar i` that moves while a scan runs. A status line `.msg` is plain text; `.msg.err` adds an
error icon.

**History.** One saved result is `.hist`: icon, file name, short SHA-256, verdict word, score. The icon is a
cross, a triangle or a tick, and the colour follows `.bad`, `.sus` or `.ok`.

**Site blocking.** The list head `.listhead` holds Select all, the count and "Unblock selected". A blocked
domain is `.domain`: a `.hit` checkbox, the name `.dname` and an Unblock `.lk`. Calls to the helper are queued
and run one at a time, so the hosts file is written in order.

**Narrow panel.** `#sc-side` is the sidebar block as a panel, shown with `.shown` and out of the keyboard order
when closed. `.scrim` dims the results behind it. It closes with Escape, a click on the scrim, the bar, or when
focus leaves it.

## Screens

All of these are the preview with sample data (made-up file names and a made-up user), taken in WebKit at 2x by
`desktop/preview/screenshot.py`. The app on Windows draws text a little differently.

**Scan idle.**

![The Scan screen before a scan: the Quick preset with five folders ticked and the sentence Ready to scan.](images/scan-idle.png)

**Scan scanning.**

![A scan running: the controls are dimmed, the progress bar moves and the files found so far are listed.](images/scan-scanning.png)

**Scan results.**

![A finished Quick scan: the headline, the counts, chips for each place and one row for each flagged file.](images/scan-results.png)

**Scan results open.**

![One result row opened to show every reason, the path and the SHA-256.](images/scan-results-open.png)

**Scan clean.**

![A scan that found nothing: Nothing looks wrong, with the counts.](images/scan-clean.png)

**Scan custom.**

![The Custom preset before any folder is chosen, with Add a folder and Check one file.](images/scan-custom.png)

**Scan file check.**

![The verdict for one checked file, with its reasons, path and SHA-256.](images/scan-file-check.png)

**History.**

![The History view: the saved results, newest first, each with an icon, a short SHA-256, a verdict word and a score.](images/history.png)

**Blocking on.**

![The Site blocking view with the privileged helper running and three blocked domains with checkboxes.](images/blocking-on.png)

**Blocking off.**

![The Site blocking view with the helper off, offering Enable site blocking.](images/blocking-off.png)

**Signatures.**

![The Signatures view with a saved Auth-Key: the count, Sync signatures and the key controls.](images/signatures.png)

**Narrow results.**

![The narrow layout at 720 px: two toolbar rows, icon-only navigation and the bar for what a scan checks.](images/narrow-results.png)

**Narrow panel.**

![The narrow layout with the panel for what a scan checks open over the results.](images/narrow-panel.png)

### Dark theme screens

The same 13 screens with `?theme=dark`.

**Scan idle, dark.**

![The dark theme: the Scan screen before a scan: the Quick preset with five folders ticked and the sentence Ready to scan.](images/scan-idle-dark.png)

**Scan scanning, dark.**

![The dark theme: a scan running: the controls are dimmed, the progress bar moves and the files found so far are listed.](images/scan-scanning-dark.png)

**Scan results, dark.**

![The dark theme: a finished Quick scan: the headline, the counts, chips for each place and one row for each flagged file.](images/scan-results-dark.png)

**Scan results open, dark.**

![The dark theme: one result row opened to show every reason, the path and the SHA-256.](images/scan-results-open-dark.png)

**Scan clean, dark.**

![The dark theme: a scan that found nothing: Nothing looks wrong, with the counts.](images/scan-clean-dark.png)

**Scan custom, dark.**

![The dark theme: the Custom preset before any folder is chosen, with Add a folder and Check one file.](images/scan-custom-dark.png)

**Scan file check, dark.**

![The dark theme: the verdict for one checked file, with its reasons, path and SHA-256.](images/scan-file-check-dark.png)

**History, dark.**

![The dark theme: the History view: the saved results, newest first, each with an icon, a short SHA-256, a verdict word and a score.](images/history-dark.png)

**Blocking on, dark.**

![The dark theme: the Site blocking view with the privileged helper running and three blocked domains with checkboxes.](images/blocking-on-dark.png)

**Blocking off, dark.**

![The dark theme: the Site blocking view with the helper off, offering Enable site blocking.](images/blocking-off-dark.png)

**Signatures, dark.**

![The dark theme: the Signatures view with a saved Auth-Key: the count, Sync signatures and the key controls.](images/signatures-dark.png)

**Narrow results, dark.**

![The dark theme: the narrow layout at 720 px: two toolbar rows, icon-only navigation and the bar for what a scan checks.](images/narrow-results-dark.png)

**Narrow panel, dark.**

![The dark theme: the narrow layout with the panel for what a scan checks open over the results.](images/narrow-panel-dark.png)

## Motion

Motion is short and only helps. Four things move, each for under 200 ms apart from the looping bar. Nothing
animates on typing, ticking a box, filtering or a redraw. Only opacity and transform are animated, never
`transition: all`.

| What | How long | What it does |
|---|---|---|
| Button press | `140ms` | Scales the button to 0.97 while it is pressed |
| A view appears | `120ms` | Fades from transparent when a view is shown |
| Results appear | `160ms` | The first five rows rise 4 px and fade in, in steps of `30ms`, `60ms`, `90ms` and `120ms` |
| Progress bar | `1.6s` | A segment slides along the track by transform, and repeats while a scan runs |
| Narrow panel | `160ms` | Fades and slides 4 px when it opens or closes |

The rows rise only when the screen enters a new phase (the list notes its phase in `data-phase`), because the
list is drawn again on every change and would otherwise replay the rise each time.

With `prefers-reduced-motion: reduce` the press, the rise, the bar and the panel stand still. Only the short fade
of a view stays.

## Accessibility

- **Focus.** Every link, button, input and tab stop has a 2 px ring in `--accent`, 2 px outside the control
  (inside the edge for chips and rows, so nothing clips it). Nothing removes an outline without a replacement.
- **Targets.** Everything a person presses is at least `2.25rem` high. See "Layout".
- **Names.** An icon-only control has a name. The navigation links hold their label as text that is clipped away
  at narrow width, not removed, and each has a tooltip. Icons are hidden from assistive technology when the
  words are next to them. A button the page draws without text has an `aria-label`.
- **Not by colour alone.** Verdicts have a shape, a colour and a word.
- **Status.** The sentence under a headline, the sync result, the key line and the blocking status are live
  regions (`role="status"`), so they are read when they change.
- **Keyboard.** Tab moves through the toolbar, the sidebar, the navigation and then the views. The mode switch is
  one stop and the arrow keys move inside it. Space toggles a checkbox. Enter and Space press a button and open
  or close the narrow panel; Escape closes the panel, and so does moving focus out of it. Enter in the domain
  field blocks; Enter in the key field saves.
- **Order at narrow width.** The navigation icons appear in the top row but come after the bar in the keyboard
  order, because they follow the sidebar in the page. This is a known limit.

## Writing

Plain sentences. Numbers one to nine are words, ten and up are digits with commas (48,731). Dates are
dd/mm/yyyy in documents and "11 Nov, 18:02" in the app. No em or en dashes anywhere (a test checks the page,
the scripts and the documents). Say what happened, then what the person can do. Errors keep the backend's
text.

## Working with it

`desktop/preview/` runs the real page in a browser with made-up data, so every screen can be looked at without
building the app. From `desktop`, run `python -m http.server 8000` and open
`http://localhost:8000/preview/index.html`. The view is the page's own hash (`#scan`, `#history`, `#blocking`,
`#signatures`); what the commands answer is set by flags in `?state=`, separated by commas.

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

`?theme=dark` or `?theme=light` forces a theme; without it the page follows the system setting. `?scale=125` shows the text at 125%, like the Windows text size setting. `desktop/preview/screenshot.py` makes the 26 screenshots (13 screens in each theme) in docs/images. The layout follows the window's
own width, so open the page in a window narrower than 860 px (720 is the app's minimum) to see the narrow
layout. The preview is not part of the app; `frontendDist` is `src`, so the folder is never bundled.
