# Trifecta Card: design spec

`receiptd card` writes `card.png` (1200x630), `card-square.png` (1080x1080),
`card.svg` (1200x630) and the signed `card.json`. This page covers the three
images. `receiptd/card/render_card.py` builds one list of draw operations
(`_build_ops`), and both the PNG and SVG renderers consume it, so geometry,
sizes and colours are shared by both formats.

Rendering uses Pillow and the standard library only. Fonts come from the
system; nothing is bundled or downloaded.

## Grid and spacing

* Base unit is 8px.
* The margin is 48px at 1200x630 and 56px at 1080x1080.
* Panel padding is 24px at 1200x630 and 28px at 1080x1080. The gutter
  between metric tiles is 16px.
* The footer is pinned to the bottom margin.
* At 1200x630, tiles are sized to their content. The spare height is split
  equally between the header/verdict, verdict/tiles and tiles/footer gaps.
* At 1080x1080, the evidence panel is sized to its rows. Each gap grows by
  at most 16px, and any remaining height sits above the footer, so the
  content stays one block.
* The 4px top edge is the one half-unit exception (see Verdict).

## Type

The faces come from the system in this order:

| Role | Used when installed | Default (no extra fonts) |
|---|---|---|
| Sans | Inter (SemiBold, Medium, Regular) | Liberation Sans (Linux) or Arial (macOS), then DejaVu Sans, FreeSans, Helvetica |
| Mono | JetBrains Mono | DejaVu Sans Mono (Linux) or Menlo (macOS), then Liberation Mono |

* **Inter is optional.** Neither Inter nor JetBrains Mono ships with
  macOS, with `ubuntu-latest`, or with the package. Bundling one would
  mean editing `package-data` in the pinned `pyproject.toml`.
* **The default experience is the fallback.** Liberation Sans is a metric
  clone of Arial and Menlo is derived from DejaVu Sans Mono, so a default
  card lays out the same on Linux and macOS.
* **Docs screenshots use the default.** `docs/trifecta_example.png` and
  `docs/graph*.png` are rendered with Inter and JetBrains Mono hidden, so
  they match what `receiptd card --demo` produces on a clean machine.
* **Both paths are tested.**
  `test_fallback_fonts_layout_never_clips_or_overlaps` renders every
  fixture at both sizes with Inter hidden and checks that no text clips
  or overlaps, so the fallback layout runs in CI and on machines that
  have Inter.
* The SVG names the same families, led by Inter and JetBrains Mono, with
  platform UI fonts as fallbacks.

Each card uses four sizes:

| Role    | 1200x630 | 1080x1080 | Face |
|---------|----------|-----------|------|
| Verdict | 40px     | 48px      | SemiBold (Bold in the fallback) |
| Numeral | 56px     | 64px      | SemiBold (Bold in the fallback), tabular figures |
| Label   | 16px     | 18px      | Regular; Medium for the title |
| Footer  | 13px     | 14px      | Regular; Medium caps with 0.06em tracking for eyebrows; mono for evidence and the verify command |

* SemiBold is used only for the verdict word and the stat numerals.
* Mono is used only for the verify command, the evidence examples and the
  evidence table.
* **Tabular figures:**
  * With Inter, the numerals use its `tnum` feature, so every digit is
    25.88px wide at 40px. The SVG asks for `font-variant-numeric:
    tabular-nums`.
  * `tnum` is applied to numerals only, because in Inter it also widens
    hyphens.
  * Without libraqm, Inter's figures stay proportional. The fallback
    faces, Liberation Sans, Arial and DejaVu, have equal-width figures by
    default.
* Eyebrows (PRIVATE DATA, EVIDENCE) are tracked character by character in
  the PNG and use `letter-spacing` in the SVG.

## Palette

The palette is the GitHub-dark family: a neutral field, panels, one
accent, and one saturated verdict colour per card. Contrast is the WCAG
2.x ratio, measured from sRGB relative luminance against both surfaces
text sits on.

| Token  | Hex     | Use                                        | On BG   | On PANEL |
|--------|---------|--------------------------------------------|---------|----------|
| BG     | #0D1117 | field                                      | n/a     | n/a      |
| PANEL  | #161B22 | verdict, tile and evidence panels          | n/a     | n/a      |
| BORDER | #30363D | panel strokes, hairlines, bar track, neutral top edge | non-text | non-text |
| FG     | #E6EDF3 | primary text, numerals, evidence           | 16.02:1 | 14.64:1  |
| DIM    | #8B949E | labels, eyebrows, footer, coverage bar fill | 6.15:1 | 5.62:1   |
| ACCENT | #58A6FF | verify command only                        | 7.49:1  | 6.85:1   |
| RED    | #F85149 | RED verdict, its panel edge and top edge   | 5.65:1  | 5.16:1   |
| AMBER  | #D29922 | YELLOW verdict and its panel edge          | 7.50:1  | 6.85:1   |
| GREEN  | #3FB950 | GREEN verdict and its panel edge           | 7.45:1  | 6.81:1   |

Every text pair clears 4.5:1, including 13px footer text.

## Verdict

The verdict comes from `report.level`, the same value signed into
`card.json`.

| Level  | Word            | Glyph    | Colour |
|--------|-----------------|----------|--------|
| RED    | LETHAL TRIFECTA | octagon cut by a bar | RED |
| YELLOW | 2 OF 3          | triangle | AMBER  |
| GREEN  | CLEAN           | circle   | GREEN  |

* The words are read from `render_terminal.LEVEL_TITLE`, so the card and
  the terminal output always use the same vocabulary. If the vocabulary
  changes, change it there, together with `docs/reference.md`.
* We rejected gate words such as DENY. The card summarises sessions that
  have already happened; nothing is being denied.
* Colour, shape and word each carry the verdict, so the card reads in
  greyscale and for colour-blind viewers.
* At verdict size a plain regular octagon reads as a circle, so the RED
  octagon is cut by a horizontal bar (62% of its width, 20% of its height)
  in the panel colour. Checked in greyscale on a 320px LANCZOS thumbnail
  against the GREEN circle.
* Glyphs are geometry, not font characters, so they are identical in the
  PNG and SVG. A glyph is as tall and wide as the verdict cap height, sits
  on the verdict baseline, and has 16px clear to the word. The PNG draws
  it at 4x and downsamples.
* The verdict panel has a 3px edge in the verdict colour.
  * Inside, left: the sentence "All three present in N of M sessions".
    When some but not all sessions have all three, the sentence ends with
    the share as a whole percent, "(18%)", using "<1%" and ">99%" rather
    than rounding a partial share to 0% or 100%.
  * Inside, right: the call count and date window, "7 calls · Nov 9,
    2026", on the sentence baseline. The session count is not repeated
    there.
* Counts agree with their nouns: "1 of 1 session", "1 call". The same
  rule applies to the tiles' "Seen in" line.
* The 4px top edge is RED for a RED verdict and BORDER otherwise. It marks
  a RED card even when the card is cropped, and it is what
  `test_png_red_only_when_trifecta_present` samples at pixel (10, 2).

## Hierarchy

1. **Verdict panel.**
2. **Three metric tiles** (Private data, Untrusted input, Egress). Each has:
   * a tracked eyebrow;
   * the call count as a numeral with "call(s)";
   * "Seen in n of M sessions", with a 4px coverage bar (DIM on BORDER)
     only when the share is partial: at 0% or 100% the sentence says it
     all;
   * below a hairline, one evidence example in mono, or "No hits". Egress
     reads "Tool egress to host", or "egress via" for a command, so the
     same host under Untrusted input and Egress doesn't look like a
     duplicate.
3. **Provenance footer,** under one full-width hairline: "Generated
   locally · Ed25519-signed · offline hash-chain checking", and
   `receiptd verify-card <card.json>` in ACCENT mono. Footer text sits on
   the same left and right edges as the panel text above (margin + panel
   padding), so the calls and date line and the verify command share one
   right edge.
4. **Repo line.**

The 1080x1080 card is its own composition. The verdict stacks over the
tiles, and an evidence panel below holds up to eight rows from
`report.top_evidence`: category, tool, target and call index, in mono.
Its eyebrow reads "N of M". Targets are the strings already in the
signed evidence, so redaction applies unchanged.

## Logo lockup

* The header uses the Receiptd lockup, the receipt-and-# mark plus the
  "Receiptd" wordmark: `receiptd/card/assets/lockup.png`, white on
  transparent.
* `lockup-black.png` is the same artwork in black for light backgrounds.
  The ledger page (`receiptd graph`) switches between the two with
  `prefers-color-scheme`. `logo.png` is the mark alone, on a square canvas.
* All three come from one master image, so their shapes are identical.
* The lockup is 32px tall at 1200x630 and 40px at 1080x1080.
* Clear space equals the wordmark's cap height: the "R" is 190 of the
  lockup's 410 master pixels. Nothing else sits within that distance.
* "Trifecta Card" and the subtitle are right-aligned, spanning the
  lockup's height.
* At a 320px-wide thumbnail, the verdict word and glyph read clearly, and
  so does the lockup's mark. We checked this with a LANCZOS downscale of
  the demo render.

## Panels

* Panels have a 1px BORDER stroke and a 2px radius.
* No shadows and no gradients.
* Each panel has at most one internal hairline. The tile's hairline sits
  above the example; the evidence panel's sits under its heading.

## SVG parity

* `render_card_svg` walks the same operations as the PNG renderer.
* Text is `<text>` at the same baseline coordinates, sizes and weights,
  so it stays selectable. Glyphs are `<polygon>`/`<circle>` with the same
  points.
* The lockup is embedded as the same cropped and resized PNG.
* Rasterised in Chromium, the 1200x630 demo SVG differs from the PNG by
  more than 40/255 in 0.89% of pixels with Inter installed, and in 2.48%
  with Inter and JetBrains Mono hidden. Both differences sit inside the
  text area; geometry, panels and the lockup match. The fallback figure is
  higher because Chromium resolves the SVG's font list on its own, so it
  can pick a different fallback face from Pillow's.

## What we deliberately did not do

* No shadows, gradients, emoji or icon sets. The only images are the
  lockup and the verdict glyph.
* No second saturated colour. Category labels are not colour-coded, the
  coverage bars are neutral, and ACCENT appears once.
* No bundled or downloaded font. Inter and JetBrains Mono are used only
  when installed. Shipping them would mean a new packaged asset, and
  `pyproject.toml` is pinned.
* No gate vocabulary (DENY/ALLOW) on the card. Blocking is the PreToolUse
  hook's job; the card only summarises.
* The 1200x630 card has no evidence table: three examples in the tiles is
  the limit before the verdict stops being the first read.
* No claim about which model ran a session. The card summarises tool calls
  in the logs it was given.
