# Trifecta Card: design spec

`receiptd card` writes `card.png` (1200x630), `card-square.png` (1080x1080),
`card.svg` (1200x630) and the signed `card.json`. This page covers the three
images. `receiptd/card/render_card.py` builds one list of draw operations
(`_build_ops`), and both the PNG and SVG renderers consume it. The geometry,
sizes and colours below are therefore shared by both formats.

Rendering uses Pillow and the standard library only. Fonts come from the
system font list in `render_card.py`; nothing is bundled or downloaded.

## Grid and spacing

* Base unit is 8px. Vertical rhythm is set in multiples of it: 32px between
  a baseline and the next hairline, 40px from a hairline to the next label
  baseline, and 56px from a label to a numeral baseline.
* The margin is 48px at 1200x630 and 56px at 1080x1080.
* The stat row has three equal columns. The gutter is 24px at 1200x630 and
  32px at 1080x1080.
* The footer is pinned to the bottom margin. At 1200x630 the spare height
  between the verdict and the footer is split evenly above and below the
  stat row, snapped to the grid.
* The 4px top edge is the one half-unit exception (see Verdict).

## Type

Faces are DejaVu Sans, then Liberation Sans, FreeSans, Arial and Helvetica.
Mono is DejaVu Sans Mono, then Liberation Mono and Menlo.

Each card uses at most four sizes:

| Role    | 1200x630 | 1080x1080 | Face    | Measured cap height |
|---------|----------|-----------|---------|---------------------|
| Verdict | 56px     | 72px      | bold    | 41px / 52px         |
| Numeral | 40px     | 48px      | bold    | 29px / 35px         |
| Label   | 18px     | 20px      | regular | 13px / 15px         |
| Footer  | 14px     | 16px      | regular or mono | 10px / 12px |

* Bold is used only for the verdict word and the stat numerals.
* Sentences, labels and metadata are regular.
* Mono is used only for the verify command, the per-category evidence
  example and the evidence table rows.
* Numerals are tabular. Every DejaVu Sans Bold digit measures 27.83px wide
  at 40px and 33.41px at 48px, so counts align without OpenType features.
  Liberation Sans digits are also equal-width.

## Palette

The palette is the GitHub-dark family: a neutral field, one accent, and one
saturated verdict colour per card. Contrast is the WCAG 2.x ratio against
the field (#0D1117), computed from sRGB relative luminance.

| Token  | Hex     | Use                                   | Contrast on BG |
|--------|---------|---------------------------------------|----------------|
| BG     | #0D1117 | field                                 | n/a            |
| BORDER | #30363D | hairlines, neutral top edge (non-text) | 1.55:1        |
| FG     | #E6EDF3 | primary text, numerals, evidence      | 16.02:1        |
| DIM    | #8B949E | labels, secondary text, footer        | 6.15:1         |
| ACCENT | #58A6FF | verify command only                   | 7.49:1         |
| RED    | #F85149 | RED verdict and its top edge          | 5.65:1         |
| AMBER  | #D29922 | YELLOW verdict                        | 7.50:1         |
| GREEN  | #3FB950 | GREEN verdict                         | 7.45:1         |

All text clears 4.5:1, including the 14px footer. The verdict word is large
text, so its threshold is 3:1, and every verdict colour clears 4.5:1 anyway.
Panels are gone, so all text sits directly on BG and these are the only
pairs.

## Verdict

The verdict comes from `report.level`, the same value signed into
`card.json`.

| Level  | Word            | Glyph    | Colour |
|--------|-----------------|----------|--------|
| RED    | LETHAL TRIFECTA | octagon  | RED    |
| YELLOW | 2 OF 3          | triangle | AMBER  |
| GREEN  | CLEAN           | circle   | GREEN  |

* The words are read from `render_terminal.LEVEL_TITLE`, so the card and
  the terminal output always use the same vocabulary. If the vocabulary
  changes, change it in that one place, together with
  `docs/reference.md`.
* We rejected gate words such as DENY: the card summarises sessions that
  have already happened, and nothing is being denied.

* Colour, shape and word each carry the verdict, so the card still reads
  in greyscale and for colour-blind viewers.
* Glyphs are drawn as geometry, not font characters, so they are identical
  in the PNG and SVG. The glyph is as tall and wide as the verdict cap
  height, sits on the verdict baseline, and has 16px clear to the word.
  The PNG glyph is drawn at 4x and downsampled to match the type's
  anti-aliasing.
* The sentence "All three present in N of M sessions" sits one line below,
  with the session rate right-aligned on the same baseline.
* The 4px top edge is RED on LETHAL TRIFECTA and BORDER otherwise. It is the only
  full-bleed colour. It marks a LETHAL TRIFECTA card even when the card is cropped,
  and it is what `test_png_red_only_when_trifecta_present` samples at
  pixel (10, 2).

At a 320px-wide thumbnail, the 1200x630 verdict cap height is about 11px
and the glyph about 11px square. Glyph and word stay legible for all three
levels; we checked this by downscaling the demo renders with LANCZOS.

## Hierarchy

1. **Verdict:** glyph, word and sentence.
2. **Stat row:** three columns. Each has a label (Private data, Untrusted
   input, Egress), the call count as a numeral with "call(s)", "Seen in n
   of M sessions", and one evidence example in mono. With no hits the
   example reads "No hits".
3. **Provenance footer:** "Generated locally · Ed25519-signed · offline
   hash-chain checking" on the left, `receiptd verify-card <card.json>` in
   ACCENT mono on the right.
4. **Repo line:** github.com/NickAltstein/receiptd.

The 1080x1080 card is its own composition, not a stretched 1200x630. The
verdict stacks over the stat row, and the extra height holds an evidence
table. The table shows up to eight rows from `report.top_evidence`
(category, tool, target and call index, all in mono), with "N of M" at
the right of its heading. Targets are the same strings already in the
signed evidence, so redaction applies unchanged.

## Logo lockup

* The card header uses the Receiptd lockup, the receipt-and-# mark plus
  the "Receiptd" wordmark: `receiptd/card/assets/lockup.png`, white on
  transparent.
* `lockup-black.png` is the same artwork in black for light backgrounds;
  the ledger page (`receiptd graph`) switches between the two with
  `prefers-color-scheme`. `logo.png` is the mark alone, on a square canvas.
* All three come from one master image, so their shapes are identical.
* The lockup is 48px tall at 1200x630 and 56px at 1080x1080, well above
  the 24px minimum.
* Clear space after the lockup equals the wordmark's cap height: the "R"
  is 190 of the lockup's 410 master pixels, so 22px at 1200x630 and 26px
  at 1080x1080.
* The title "Trifecta Card" and the subtitle stack to the right of that
  clear space.
* At a 320px-wide thumbnail the lockup is about 13px tall and the wordmark
  cap height about 6px. Both the mark and "Receiptd" still read; we
  checked a LANCZOS downscale of the demo render.

## SVG parity

* `render_card_svg` walks the same operations as the PNG renderer.
* Text is `<text>` at the same baseline coordinates and sizes, so it stays
  selectable. Glyphs are `<polygon>`/`<circle>` with the same points.
* The lockup is embedded as the same cropped and resized PNG.
* Rasterised in Chromium, the 1200x630 SVG differs from the PNG in 0.9% of
  pixels by more than 40/255, all of it on glyph anti-aliasing edges.

## What we deliberately did not do

* No panels, cards-in-cards, rounded tiles, shadows, gradients, emoji or
  icon sets. Hairlines only, at most one per region.
* No second saturated colour. Category labels are not colour-coded, and
  ACCENT appears once.
* No bundled or downloaded font. Bundling would mean a new packaged asset,
  and `pyproject.toml` is pinned.
* No bold for labels or sentences, and no mono for prose.
* The 1200x630 card has no evidence table: three examples in the stat row
  is the limit before the verdict stops being the first read.
* No claim about which model ran a session. The card summarises tool calls
  in the logs it was given.
* No gate vocabulary (DENY/ALLOW) on the card. Blocking is the PreToolUse
  hook's job; the card only summarises.
