"""Pillow-based visual card renderer: card.png (1200x630 & 1080x1080) + card.svg.

Pure Pillow - no browser, no Playwright, no HTML. Both 1200x630 (social) and
1080x1080 (square) are rendered from the same layout template.
"""

from __future__ import annotations

import base64
import hashlib
import io
from datetime import datetime
from pathlib import Path
from typing import Iterable

from PIL import Image, ImageDraw, ImageFont

from receiptd.card.models import CATEGORIES, Report
from receiptd.card.render_terminal import LEVEL_TITLE

WIDTH, HEIGHT = 1200, 630
SOCIAL_SIZE = (1200, 630)
SQUARE_SIZE = (1080, 1080)
SUPPORTED_SIZES = (SOCIAL_SIZE, SQUARE_SIZE)

DEFAULT_LOGO_PATH = Path(__file__).resolve().parent / "assets" / "logo.png"
DEFAULT_LOCKUP_PATH = Path(__file__).resolve().parent / "assets" / "lockup.png"
# Cap height of the "R" in the lockup's wordmark as a share of lockup height
# (190 of 410 px in the master artwork); sets the lockup's clear space.
WORDMARK_CAP_RATIO = 190 / 410
REPO_URL = "github.com/NickAltstein/receiptd"
SUBTITLE_TEXT = "Signed summary of a session's tool-use profile"
FOOTER_SUMMARY = "Generated locally · Ed25519-signed · offline hash-chain checking"

# Palette: GitHub-dark neutrals, one accent, one saturated verdict colour per card.
# Contrast ratios against BG are measured in docs/design/card.md.
BG = (13, 17, 23)  # #0D1117
BORDER = (48, 54, 61)  # #30363D, hairlines only
FG = (230, 237, 243)  # #E6EDF3
DIM = (139, 148, 158)  # #8B949E
ACCENT = (88, 166, 255)  # #58A6FF, verify command only
RED = (248, 81, 73)  # #F85149
AMBER = (210, 153, 34)  # #D29922
GREEN = (63, 185, 80)  # #3FB950

# Same words as the terminal renderer (documented in docs/reference.md), so the
# card and the terminal never disagree on a verdict.
VERDICT_WORDS = dict(LEVEL_TITLE)
VERDICT_COLORS = {"RED": RED, "YELLOW": AMBER, "GREEN": GREEN}
NO_HITS = "No hits in audited sessions"

FONTS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
    "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    "/System/Library/Fonts/Helvetica.ttc",
]
REGULAR_FONTS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/System/Library/Fonts/Helvetica.ttc",
]
MONO_FONTS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
    "/System/Library/Fonts/Menlo.ttc",
    "/System/Library/Fonts/SFNSMono.ttf",
]

CATEGORY_LABELS = {
    "PRIVATE": "Private data",
    "UNTRUSTED": "Untrusted input",
    "EGRESS": "Egress",
}


def _load_font(candidates: Iterable[str], size: int):
    for path in candidates:
        if Path(path).exists():
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                continue
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        return ImageFont.load_default()


def font_bold(size: int):
    return _load_font(FONTS, size)


def font_regular(size: int):
    return _load_font(REGULAR_FONTS, size)


def font_mono(size: int):
    return _load_font(MONO_FONTS, size)


def _short_hash(report: Report) -> str:
    """First 12 hex chars of SHA-256 over canonical evidence fields."""
    material = "|".join(
        f"{h.category},{h.index},{h.tool},{h.target},{h.rule}" for h in report.hits
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        try:
            return datetime.strptime(text[:10], "%Y-%m-%d")
        except ValueError:
            return None


def format_date_window(report: Report) -> str:
    """Compute absolute date range from earliest and latest session timestamps.

    Shows an absolute date range ("Nov 3 - Nov 23, 2026"); shows "<1 day" only
    when the span is under 24 hours. Never shows "Last 0 Days".
    """
    dts: list[datetime] = []
    for s in report.sessions:
        for raw in (s.started, s.ended):
            dt = _parse_iso_dt(raw)
            if dt is not None:
                dts.append(dt)
    if not dts:
        for h in report.hits:
            dt = _parse_iso_dt(h.timestamp)
            if dt is not None:
                dts.append(dt)
    if not dts:
        return "Date unavailable"

    # Normalize naive vs aware if mixed.
    aware = [d for d in dts if d.tzinfo is not None]
    if aware and len(aware) != len(dts):
        dts = [d.replace(tzinfo=None) for d in dts]

    earliest = min(dts)
    latest = max(dts)
    span_seconds = (latest - earliest).total_seconds()

    def _fmt_md(d: datetime) -> str:
        return f"{d.strftime('%b')} {d.day}"

    def _fmt_mdy(d: datetime) -> str:
        return f"{d.strftime('%b')} {d.day}, {d.year}"

    if span_seconds < 86400:
        if earliest.date() == latest.date():
            return f"{_fmt_mdy(earliest)} (<1 day)"
        return f"{_fmt_md(earliest)} - {_fmt_mdy(latest)} (<1 day)"

    if earliest.year == latest.year:
        return f"{_fmt_md(earliest)} - {_fmt_mdy(latest)}"
    return f"{_fmt_mdy(earliest)} - {_fmt_mdy(latest)}"


def _total_calls(report: Report) -> int:
    return sum(s.tool_calls for s in report.sessions)


def _trifecta_stats(report: Report) -> tuple[int, int, float]:
    total = len(report.sessions)
    tri = report.trifecta_sessions
    if tri == 0 and total == 1 and all(report.counts.get(c, 0) > 0 for c in CATEGORIES):
        tri = 1
    pct = (tri / total * 100.0) if total > 0 else 0.0
    return tri, total, pct


def _session_vector_count(report: Report, category: str) -> int:
    svc = getattr(report, "session_vector_counts", None) or {}
    val = svc.get(category)
    if val is not None and (val > 0 or len(report.sessions) != 1):
        return int(val)
    if len(report.sessions) == 1 and report.counts.get(category, 0) > 0:
        return 1
    return 0


def _example_for_category(report: Report, category: str) -> str:
    for hit in sorted(
        (h for h in report.hits if h.category == category),
        key=lambda h: h.index,
    ):
        return f"{hit.tool}: {hit.target}"
    return NO_HITS


def _truncate_to_width(draw: ImageDraw.ImageDraw, text: str, font, max_width: float) -> str:
    if max_width <= 0:
        return ""
    if draw.textlength(text, font=font) <= max_width:
        return text
    ellipsis = "…"
    lo, hi = 0, len(text)
    best = ellipsis
    while lo <= hi:
        mid = (lo + hi) // 2
        candidate = text[:mid].rstrip() + ellipsis
        if draw.textlength(candidate, font=font) <= max_width:
            best = candidate
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def _hex(rgb: tuple[int, int, int]) -> str:
    return "#{:02x}{:02x}{:02x}".format(*rgb)


def _resolve_logo_path(logo_path: Path | str | None) -> Path:
    path = Path(logo_path) if logo_path is not None else DEFAULT_LOGO_PATH
    if not path.is_file():
        raise FileNotFoundError(f"Logo file not found: {path}")
    return path


# ---------------------------------------------------------------------------
# Layout: one list of draw operations feeds both the PNG and the SVG.
# Spec and rationale: docs/design/card.md.
# ---------------------------------------------------------------------------

GRID = 8
BAND_H = 4  # top edge; red only for a RED verdict, neutral otherwise

# Per-composition metrics. Four type sizes per card: verdict, numeral, label, footer.
COMPOSITIONS = {
    SOCIAL_SIZE: {
        "margin": 48, "mark": 48, "gutter": 24,
        "sizes": {"verdict": 56, "numeral": 40, "label": 18, "footer": 14},
        "evidence_rows": 0,
    },
    SQUARE_SIZE: {
        "margin": 56, "mark": 56, "gutter": 32,
        "sizes": {"verdict": 72, "numeral": 48, "label": 20, "footer": 16},
        "evidence_rows": 8,
    },
}

FACES = {"bold": FONTS, "regular": REGULAR_FONTS, "mono": MONO_FONTS}
SVG_FAMILIES = {
    "bold": "DejaVu Sans, Liberation Sans, Arial, sans-serif",
    "regular": "DejaVu Sans, Liberation Sans, Arial, sans-serif",
    "mono": "DejaVu Sans Mono, Liberation Mono, Menlo, monospace",
}


def _font(face: str, size: int):
    return _load_font(FACES[face], size)


def _cap_height(face: str, size: int) -> int:
    """Measured height of a capital H, used to align glyph and mark to type."""
    return -_font(face, size).getbbox("H", anchor="ls")[1]


def _composition(width: int, height: int) -> dict:
    if (width, height) in COMPOSITIONS:
        return COMPOSITIONS[(width, height)]
    return COMPOSITIONS[SQUARE_SIZE if height >= width else SOCIAL_SIZE]


def _logo_mark(logo_path: Path | str | None, height: int) -> Image.Image:
    """Brand image cropped to its visible pixels and scaled to ``height``.

    Default is the lockup (mark + wordmark); a caller-supplied ``logo_path``
    is drawn as given.
    """
    path = DEFAULT_LOCKUP_PATH if logo_path is None else _resolve_logo_path(logo_path)
    with Image.open(path) as raw:
        mark = raw.convert("RGBA")
    box = mark.getchannel("A").getbbox()
    if box:
        mark = mark.crop(box)
    width = max(1, round(mark.width * height / mark.height))
    return mark.resize((width, height), Image.Resampling.LANCZOS)


def _glyph_points(level: str, box: tuple[float, float, float, float]) -> list[tuple[float, float]]:
    """Verdict glyph geometry: octagon (RED), triangle (YELLOW). GREEN is a circle."""
    x0, y0, x1, y1 = box
    w, h = x1 - x0, y1 - y0
    if level == "RED":
        k = 0.2929  # 1 - 1/sqrt(2): regular octagon inscribed in the box
        return [
            (x0 + w * k, y0), (x1 - w * k, y0), (x1, y0 + h * k), (x1, y1 - h * k),
            (x1 - w * k, y1), (x0 + w * k, y1), (x0, y1 - h * k), (x0, y0 + h * k),
        ]
    return [(x0 + w / 2, y0), (x1, y1), (x0, y1)]


def _glyph_image(level: str, size: int, color) -> Image.Image:
    """Supersampled glyph so the edges are anti-aliased like the type."""
    scale = 4
    big = Image.new("RGBA", (size * scale, size * scale), (0, 0, 0, 0))
    d = ImageDraw.Draw(big)
    box = (0, 0, size * scale - 1, size * scale - 1)
    if level == "GREEN":
        d.ellipse(box, fill=color)
    else:
        d.polygon(_glyph_points(level, box), fill=color)
    return big.resize((size, size), Image.Resampling.LANCZOS)


def _build_ops(report: Report, width: int, height: int, json_name: str, logo_path=None) -> list[tuple]:
    """Compute every element of the card as a draw operation.

    ("rect", box, color) | ("text", (x, y), text, face, size_key, color, anchor)
    | ("glyph", level, box, color) | ("logo", box)
    Text positions are baselines; anchor is "ls" (left) or "rs" (right).
    """
    comp = _composition(width, height)
    m, sizes, gutter = comp["margin"], comp["sizes"], comp["gutter"]
    measure = ImageDraw.Draw(Image.new("RGB", (1, 1)))
    inner_l, inner_r = m, width - m
    inner_w = inner_r - inner_l
    level = report.level if report.level in VERDICT_WORDS else "GREEN"
    tone = VERDICT_COLORS[level]
    ops: list[tuple] = []

    def fit(text: str, face: str, size_key: str, max_w: float) -> str:
        return _truncate_to_width(measure, text, _font(face, sizes[size_key]), max_w)

    def width_of(text: str, face: str, size_key: str) -> float:
        return measure.textlength(text, font=_font(face, sizes[size_key]))

    def text(x, y, value, face, size_key, color, anchor="ls"):
        ops.append(("text", (x, y), value, face, size_key, color, anchor))

    def hairline(y):
        ops.append(("rect", (inner_l, y, inner_r, y + 1), BORDER))

    tri_count, total_sessions, tri_pct = _trifecta_stats(report)

    # Top edge: the only full-bleed colour, and red only for a RED verdict.
    ops.append(("rect", (0, 0, width, BAND_H), RED if level == "RED" else BORDER))

    # Header: mark alone, title and subtitle stacked to the mark's height, meta right.
    mark_h = comp["mark"]
    mark = _logo_mark(logo_path, mark_h)
    ops.append(("logo", (inner_l, m, inner_l + mark.width, m + mark_h)))
    clear = round(mark_h * WORDMARK_CAP_RATIO)  # clear space = wordmark cap height
    text_x = inner_l + mark.width + clear
    title_base = m + _cap_height("regular", sizes["label"]) + 3
    sub_base = m + mark_h - 2
    meta = f"{format_date_window(report)}  ·  {_total_calls(report):,} calls"
    meta_w = min(width_of(meta, "regular", "label"), inner_w / 2)
    text(inner_r, title_base, fit(meta, "regular", "label", meta_w), "regular", "label", DIM, "rs")
    # Lockup: mark + "receiptd" wordmark; the title follows after one cap height.
    title_w = inner_r - text_x - meta_w - 2 * GRID
    text(text_x, title_base, fit("Trifecta Card", "regular", "label", title_w), "regular", "label", FG)
    text(text_x, sub_base, fit(SUBTITLE_TEXT, "regular", "footer", inner_r - text_x), "regular", "footer", DIM)

    # Verdict: glyph + word in the verdict colour, sentence below.
    v_top = m + mark_h + 5 * GRID
    v_cap = _cap_height("bold", sizes["verdict"])
    v_base = v_top + v_cap
    ops.append(("glyph", level, (inner_l, v_top, inner_l + v_cap, v_base), tone))
    word_x = inner_l + v_cap + 2 * GRID
    text(word_x, v_base, VERDICT_WORDS[level], "bold", "verdict", tone)
    sentence = f"All three present in {tri_count} of {total_sessions} sessions"
    s_base = v_base + 5 * GRID
    rate = f"{tri_count} of {total_sessions} sessions, {tri_pct:.1f}%"
    rate_w = min(width_of(rate, "regular", "label"), inner_w / 3)
    text(inner_r, s_base, fit(rate, "regular", "label", rate_w), "regular", "label", DIM, "rs")
    text(inner_l, s_base, fit(sentence, "regular", "label", inner_w - rate_w - 3 * GRID),
         "regular", "label", FG)

    # Footer position is fixed to the bottom margin.
    repo_base = height - m - 4
    prov_base = repo_base - 4 * GRID
    footer_rule = prov_base - 4 * GRID

    # Stat row: three columns, one hairline above. Without an evidence table the
    # spare height is split evenly above and below the row, snapped to the grid.
    rule_y = s_base + 4 * GRID
    if not comp["evidence_rows"]:
        spare = footer_rule - (rule_y + 20 * GRID) - 4 * GRID
        rule_y += max(0, spare // 2 // GRID * GRID)
    hairline(rule_y)
    col_w = (inner_w - 2 * gutter) / 3
    label_base = rule_y + 5 * GRID
    num_base = label_base + 7 * GRID
    seen_base = num_base + 4 * GRID
    ex_base = seen_base + 4 * GRID
    for i, category in enumerate(CATEGORIES):
        x = round(inner_l + i * (col_w + gutter))
        text(x, label_base, fit(CATEGORY_LABELS[category], "regular", "label", col_w), "regular", "label", DIM)
        count = report.counts.get(category, 0)
        numeral = f"{count:,}"
        unit = " call" if count == 1 else " calls"
        num_w = width_of(numeral, "bold", "numeral")
        text(x, num_base, numeral, "bold", "numeral", FG)
        text(x + num_w, num_base, fit(unit, "regular", "label", col_w - num_w), "regular", "label", DIM)
        seen = f"Seen in {_session_vector_count(report, category)} of {total_sessions} sessions"
        text(x, seen_base, fit(seen, "regular", "footer", col_w), "regular", "footer", DIM)
        example = _example_for_category(report, category)
        if example == NO_HITS:
            example = "No hits"
        face = "regular" if example == "No hits" else "mono"
        text(x, ex_base, fit(example, face, "footer", col_w), face, "footer", FG if face == "mono" else DIM)

    # Footer: provenance line, then repo line, one hairline above.
    hairline(footer_rule)
    command = f"receiptd verify-card {json_name}"
    cmd_w = min(width_of(command, "mono", "footer"), inner_w / 2)
    text(inner_r, prov_base, fit(command, "mono", "footer", cmd_w), "mono", "footer", ACCENT, "rs")
    text(inner_l, prov_base, fit(FOOTER_SUMMARY, "regular", "footer", inner_w - cmd_w - 3 * GRID),
         "regular", "footer", DIM)
    text(inner_l, repo_base, fit(REPO_URL, "regular", "footer", inner_w), "regular", "footer", DIM)

    # Square only: the extra height becomes an evidence table.
    rows = comp["evidence_rows"]
    if rows:
        e_rule = ex_base + 5 * GRID
        hairline(e_rule)
        head_base = e_rule + 5 * GRID
        text(inner_l, head_base, "Evidence", "regular", "label", DIM)
        shown = report.top_evidence(rows)
        if shown:
            text(inner_r, head_base, f"{len(shown)} of {len(report.hits)}", "regular", "label", DIM, "rs")
        row_base = head_base + 6 * GRID
        cat_w = width_of("UNTRUSTED", "mono", "footer") + 3 * GRID
        tool_w = width_of("WebFetch", "mono", "footer") + 3 * GRID
        idx_w = width_of("#0000", "mono", "footer")
        if not shown:
            text(inner_l, row_base, NO_HITS, "regular", "footer", DIM)
        for hit in shown:
            if row_base > footer_rule - 3 * GRID:
                break
            text(inner_l, row_base, hit.category, "mono", "footer", DIM)
            text(inner_l + cat_w, row_base, fit(hit.tool, "mono", "footer", tool_w - 2 * GRID), "mono", "footer", FG)
            target_w = inner_w - cat_w - tool_w - idx_w - 3 * GRID
            text(inner_l + cat_w + tool_w, row_base, fit(hit.target, "mono", "footer", target_w), "mono", "footer", FG)
            text(inner_r, row_base, f"#{hit.index}", "mono", "footer", DIM, "rs")
            row_base += 5 * GRID
    return ops


def render_card_png(
    report: Report,
    path,
    *,
    size: tuple[int, int] = SOCIAL_SIZE,
    logo_path: Path | str | None = None,
    json_name: str | None = None,
) -> list[tuple[str, tuple[int, int, int, int]]]:
    """Render a card PNG and return every drawn text with its measured bounds.

    ``json_name`` is the signed record the verify command names; it defaults to
    the PNG's own stem.
    """
    path = Path(path)
    width, height = size
    sizes = _composition(width, height)["sizes"]
    img = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(img)
    bounds: list[tuple[str, tuple[int, int, int, int]]] = []
    json_name = json_name or path.with_suffix(".json").name
    for op in _build_ops(report, width, height, json_name, logo_path):
        kind = op[0]
        if kind == "rect":
            x0, y0, x1, y1 = op[1]
            draw.rectangle((x0, y0, x1 - 1, y1 - 1), fill=op[2])
        elif kind == "text":
            _, (x, y), value, face, size_key, color, anchor = op
            if not value:
                continue
            font = _font(face, sizes[size_key])
            draw.text((x, y), value, font=font, fill=color, anchor=anchor)
            bounds.append((value, draw.textbbox((x, y), value, font=font, anchor=anchor)))
        elif kind == "glyph":
            _, level, (x0, y0, x1, y1), color = op
            glyph = _glyph_image(level, int(x1 - x0), color)
            img.paste(glyph, (int(x0), int(y0)), glyph)
        elif kind == "logo":
            x0, y0, x1, y1 = op[1]
            mark = _logo_mark(logo_path, y1 - y0)
            img.paste(mark, (x0, y0), mark)
    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path, "PNG")
    return bounds


# ---------------------------------------------------------------------------
# SVG companion (same draw operations)
# ---------------------------------------------------------------------------


def _svg_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def render_card_svg(
    report: Report,
    path,
    *,
    size: tuple[int, int] = SOCIAL_SIZE,
    logo_path: Path | str | None = None,
) -> None:
    """Render the SVG from the same draw operations as the PNG; text stays text."""
    path = Path(path)
    width, height = size
    sizes = _composition(width, height)["sizes"]
    json_name = path.with_suffix(".json").name
    out = [
        (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
         f'viewBox="0 0 {width} {height}">'),
        f'<rect width="{width}" height="{height}" fill="{_hex(BG)}"/>',
    ]
    for op in _build_ops(report, width, height, json_name, logo_path):
        kind = op[0]
        if kind == "rect":
            x0, y0, x1, y1 = op[1]
            out.append(f'<rect x="{x0}" y="{y0}" width="{x1 - x0}" height="{y1 - y0}" fill="{_hex(op[2])}"/>')
        elif kind == "text":
            _, (x, y), value, face, size_key, color, anchor = op
            if not value:
                continue
            weight = ' font-weight="bold"' if face == "bold" else ""
            end = ' text-anchor="end"' if anchor == "rs" else ""
            out.append(
                f'<text x="{x}" y="{y}" font-family="{SVG_FAMILIES[face]}" '
                f'font-size="{sizes[size_key]}"{weight}{end} fill="{_hex(color)}" '
                f'xml:space="preserve">{_svg_escape(value)}</text>'
            )
        elif kind == "glyph":
            _, level, (x0, y0, x1, y1), color = op
            if level == "GREEN":
                r = (x1 - x0) / 2
                out.append(f'<circle cx="{x0 + r:g}" cy="{y0 + r:g}" r="{r:g}" fill="{_hex(color)}"/>')
            else:
                pts = " ".join(f"{px:.2f},{py:.2f}" for px, py in _glyph_points(level, (x0, y0, x1, y1)))
                out.append(f'<polygon points="{pts}" fill="{_hex(color)}"/>')
        elif kind == "logo":
            x0, y0, x1, y1 = op[1]
            buf = io.BytesIO()
            _logo_mark(logo_path, y1 - y0).save(buf, "PNG")
            data = base64.b64encode(buf.getvalue()).decode("ascii")
            out.append(
                f'<image x="{x0}" y="{y0}" width="{x1 - x0}" height="{y1 - y0}" '
                f'href="data:image/png;base64,{data}"/>'
            )
    out.append("</svg>")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def render_card_files(
    report: Report,
    out_png,
    *,
    logo_path: Path | str | None = None,
) -> dict:
    """Write card.png (1200x630), card-square.png (1080x1080), card.svg, and card.json."""
    out_png = Path(out_png)
    if out_png.suffix.lower() != ".png":
        out_png = out_png.with_suffix(".png")
    out_square = out_png.with_name(f"{out_png.stem}-square.png")
    out_svg = out_png.with_suffix(".svg")
    out_json = out_png.with_suffix(".json")
    render_card_png(report, out_png, size=SOCIAL_SIZE, logo_path=logo_path)
    render_card_png(report, out_square, size=SQUARE_SIZE, logo_path=logo_path, json_name=out_json.name)
    render_card_svg(report, out_svg, size=SOCIAL_SIZE, logo_path=logo_path)
    from receiptd.card.signing import write_signed_card

    write_signed_card(report, out_json)
    return {
        "png": str(out_png),
        "square_png": str(out_square),
        "svg": str(out_svg),
        "json": str(out_json),
    }
