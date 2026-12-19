# SecureGuard design system

How the desktop app looks and why. The numbers in this document are checked against the code by
`desktop/tests/docs.test.js`, so a changed colour, size or duration fails the tests until this file is
updated. The code is in `desktop/src/` (`tokens.css`, `shell.css`); `desktop/preview/` shows every screen
with sample data (see "Working with it").

## Colour

Thirteen colours, all defined in `desktop/src/tokens.css` as OKLCH, with hex fallbacks for a browser that
cannot read OKLCH (`@supports not (color: oklch(0 0 0))`). The fallbacks are tested to be within 1/255 of the
OKLCH values. Light theme only; the dark theme is planned.

| Token | OKLCH | Hex fallback | Used for |
|---|---|---|---|
| `--bg` | `oklch(0.984 0.004 340)` | `#fcf9fb` | Page background |
| `--side` | `oklch(0.966 0.007 340)` | `#f7f2f5` | Sidebar, mode switch, the narrow panel |
| `--ink` | `oklch(0.25 0.012 340)` | `#261f23` | Body text, headings, the selected mode |
| `--muted` | `oklch(0.51 0.012 340)` | `#6b6368` | Secondary text, hints, icons, the navigation |
| `--accent` | `oklch(0.5 0.16 345)` | `#9e3378` | Buttons, links, focus ring, the current page, the progress bar |
| `--accent-ink` | `oklch(0.99 0.004 340)` | `#fefbfd` | Text on accent; also the background of fields, the selected mode and the bar (a borrowed use, see PR I) |
| `--tint` | `oklch(0.95 0.025 345)` | `#fce8f2` | The current page link and the chosen chip |
| `--line` | `oklch(0.905 0.008 340)` | `#e3dee1` | Borders and dividers |
| `--bad` | `oklch(0.5 0.17 25)` | `#b02a2d` | Likely malicious: icon, score and word; error icons |
| `--bad-bg` | `oklch(0.968 0.015 25)` | `#fff1ef` | Reserved. No rule uses it today |
| `--sus` | `oklch(0.47 0.1 72)` | `#7d5002` | Worth a look: icon, score and word; the band |
| `--sus-bg` | `oklch(0.962 0.028 85)` | `#fbf2de` | The band behind a stopped or partial scan |
| `--ok` | `oklch(0.45 0.1 152)` | `#1f6538` | Clean: icon, score and word |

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

Colour is never the only signal. A verdict is shown by shape (cross, triangle, tick), by colour and by a word
(see "Components").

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
2 px `--accent` ring as everywhere. A checkbox sits in a `.hit` label that makes a 36 px target.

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
