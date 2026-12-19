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
