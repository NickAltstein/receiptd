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
from PIL import features as pil_features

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
PANEL = (22, 27, 34)  # #161B22, panel fill
BORDER = (48, 54, 61)  # #30363D, panel strokes and hairlines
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

INTER = ["/usr/share/fonts/opentype/inter", "/usr/share/fonts/truetype/inter",
         str(Path.home() / "Library/Fonts"), "/Library/Fonts"]


def _inter(style: str) -> list[str]:
    """Inter, when the system has it installed; nothing is bundled or downloaded."""
    return [f"{d}/Inter-{style}.{ext}" for d in INTER for ext in ("otf", "ttf")]


# Fallbacks after Inter put Arial's metrics first: Arial on macOS, Liberation
# Sans (an Arial metric clone) on Linux, so the default card lays out the same
# on both. DejaVu and FreeSans follow for systems with neither.
_SANS_BOLD = [
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
]
_SANS_REGULAR = [
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    "/System/Library/Fonts/Helvetica.ttc",
]
FONTS = _inter("SemiBold") + _SANS_BOLD
MEDIUM_FONTS = _inter("Medium") + _SANS_REGULAR
REGULAR_FONTS = _inter("Regular") + _SANS_REGULAR
MONO_FONTS = [
    "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
    str(Path.home() / "Library/Fonts/JetBrainsMono-Regular.ttf"),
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
        if category == "EGRESS":
            # "to" a host (cdn.example.net), "via" a command (git push).
            host_like = "." in hit.target and " " not in hit.target
            return f"{hit.tool} egress {'to' if host_like else 'via'} {hit.target}"
        return f"{hit.tool}: {hit.target}"
    return NO_HITS


def _plural(n: int, word: str) -> str:
    """'1 session', '2 sessions': the noun follows the number it counts."""
    return word if n == 1 else f"{word}s"


def _format_pct(pct: float) -> str:
    """Whole percent, never rounding a nonzero share to 0% or a partial one to 100%."""
    if 0 < pct < 1:
        return "<1%"
    if 99 < pct < 100:
        return ">99%"
    return f"{round(pct)}%"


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
BAND_H = 4  # top edge: red only for a RED verdict, neutral otherwise
RADIUS = 2
TRACKING = 0.06  # em, uppercase eyebrows only

# Per-composition metrics. Four type sizes per card: verdict, numeral, label, footer.
COMPOSITIONS = {
    SOCIAL_SIZE: {
        "margin": 48, "lockup": 32, "gutter": 16, "pad": 24,
        "verdict_h": 104, "tile_h": 240,
        "sizes": {"verdict": 40, "numeral": 56, "label": 16, "footer": 13},
        "evidence_rows": 0,
    },
    SQUARE_SIZE: {
        "margin": 56, "lockup": 40, "gutter": 16, "pad": 28,
        "verdict_h": 128, "tile_h": 248,
        "sizes": {"verdict": 48, "numeral": 64, "label": 18, "footer": 14},
        "evidence_rows": 8,
    },
}

FACES = {"bold": FONTS, "medium": MEDIUM_FONTS, "regular": REGULAR_FONTS, "mono": MONO_FONTS}
SVG_FAMILIES = {
    "bold": "Inter, -apple-system, Segoe UI, Helvetica Neue, DejaVu Sans, Arial, sans-serif",
    "medium": "Inter, -apple-system, Segoe UI, Helvetica Neue, DejaVu Sans, Arial, sans-serif",
    "regular": "Inter, -apple-system, Segoe UI, Helvetica Neue, DejaVu Sans, Arial, sans-serif",
    "mono": "JetBrains Mono, SFMono-Regular, Menlo, DejaVu Sans Mono, monospace",
}
SVG_WEIGHTS = {"bold": 600, "medium": 500, "regular": 400, "mono": 400}
# Tabular figures need libraqm; without it the fallbacks (DejaVu) are tabular anyway.
_TEXT_FEATURES = ["tnum"] if pil_features.check("raqm") else None


def _font(face: str, size: int):
    return _load_font(FACES[face], size)


def _text_kwargs(size_key: str) -> dict:
    """Tabular figures for stat numerals only; in Inter, tnum also widens hyphens."""
    return {"features": _TEXT_FEATURES} if _TEXT_FEATURES and size_key == "numeral" else {}


def _cap_height(face: str, size: int) -> int:
    """Measured height of a capital H, used to align glyph and type."""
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
    """Verdict glyph geometry: octagon (RED), triangle (YELLOW). GREEN is a circle.

    The RED octagon also gets a horizontal bar cut through it (`_glyph_bar`), so at
    verdict size it never reads as GREEN's circle.
    """
    x0, y0, x1, y1 = box
    w, h = x1 - x0, y1 - y0
    if level == "RED":
        k = 0.2929  # 1 - 1/sqrt(2): regular octagon inscribed in the box
        return [
            (x0 + w * k, y0), (x1 - w * k, y0), (x1, y0 + h * k), (x1, y1 - h * k),
            (x1 - w * k, y1), (x0 + w * k, y1), (x0, y1 - h * k), (x0, y0 + h * k),
        ]
    return [(x0 + w / 2, y0), (x1, y1), (x0, y1)]


def _glyph_bar(box: tuple[float, float, float, float]) -> tuple[float, float, float, float]:
    """The bar cut through the RED octagon: 62% of the width, 20% of the height, centred."""
    x0, y0, x1, y1 = box
    w, h = x1 - x0, y1 - y0
    bw, bh = w * 0.62, h * 0.2
    cx, cy = x0 + w / 2, y0 + h / 2
    return (cx - bw / 2, cy - bh / 2, cx + bw / 2, cy + bh / 2)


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
        if level == "RED":
            d.rectangle(_glyph_bar(box), fill=(0, 0, 0, 0))
    return big.resize((size, size), Image.Resampling.LANCZOS)


def _build_ops(report: Report, width: int, height: int, json_name: str, logo_path=None) -> list[tuple]:
    """Compute every element of the card as a draw operation.

    ("rect", box, fill, stroke) | ("text", (x, y), text, face, size_key, color, anchor, tracking)
    | ("glyph", level, box, color) | ("logo", box)
    Text positions are baselines; anchor is "ls" (left) or "rs" (right);
    tracking is extra space per character in px (uppercase eyebrows only).
    """
    comp = _composition(width, height)
    m, sizes, gutter, pad = comp["margin"], comp["sizes"], comp["gutter"], comp["pad"]
    measure = ImageDraw.Draw(Image.new("RGB", (1, 1)))
    inner_l, inner_r = m, width - m
    inner_w = inner_r - inner_l
    level = report.level if report.level in VERDICT_WORDS else "GREEN"
    tone = VERDICT_COLORS[level]
    ops: list[tuple] = []
    track = round(sizes["footer"] * TRACKING, 2)

    def cap(face, key):
        return _cap_height(face, sizes[key])

    def width_of(text: str, face: str, size_key: str, tracking: float = 0) -> float:
        font = _font(face, sizes[size_key])
        return measure.textlength(text, font=font, **_text_kwargs(size_key)) + tracking * len(text)

    def fit(text: str, face: str, size_key: str, max_w: float) -> str:
        return _truncate_to_width(measure, text, _font(face, sizes[size_key]), max_w)

    def text(x, y, value, face, size_key, color, anchor="ls", tracking=0):
        ops.append(("text", (x, y), value, face, size_key, color, anchor, tracking))

    def eyebrow(x, y, value, color=DIM, anchor="ls"):
        text(x, y, value.upper(), "medium", "footer", color, anchor, track)

    def panel(x0, y0, x1, y1):
        ops.append(("rect", (x0, y0, x1, y1), PANEL, BORDER))

    def rule(x0, x1, y):
        ops.append(("rect", (x0, y, x1, y + 1), BORDER, None))

    tri_count, total_sessions, tri_pct = _trifecta_stats(report)

    # Top edge: the only full-bleed colour, and red only for a RED verdict.
    ops.append(("rect", (0, 0, width, BAND_H), RED if level == "RED" else BORDER, None))

    # Header: lockup left; title and subtitle right-aligned to the lockup's height.
    lock_h = comp["lockup"]
    lockup = _logo_mark(logo_path, lock_h)
    ops.append(("logo", (inner_l, m, inner_l + lockup.width, m + lock_h)))
    clear = round(lock_h * WORDMARK_CAP_RATIO)  # clear space = wordmark cap height
    right_w = inner_w - lockup.width - clear
    title_base = m + cap("medium", "label")
    text(inner_r, title_base, fit("Trifecta Card", "medium", "label", right_w), "medium", "label", FG, "rs")
    text(inner_r, m + lock_h, fit(SUBTITLE_TEXT, "regular", "footer", right_w), "regular", "footer", DIM, "rs")

    # Vertical rhythm. The footer is pinned to the bottom margin; without an
    # evidence table, tiles are sized to their content and the spare height is
    # shared equally by the three gaps (header/verdict, verdict/tiles, tiles/footer).
    repo_base = height - m - 4
    prov_base = repo_base - round(sizes["footer"] * 2)
    cmd_cap = cap("mono", "footer")
    footer_top = prov_base - cmd_cap - 2 * GRID  # footer hairline
    tile_h = (2 * pad + cap("medium", "footer") + 2 * GRID + cap("bold", "numeral")
              + round(sizes["label"] * 1.75) + GRID + 8 + 2 * pad + cmd_cap - 4)
    gaps = [4 * GRID, 2 * GRID, 4 * GRID]
    row_h = 5 * GRID
    shown = report.top_evidence(comp["evidence_rows"]) if comp["evidence_rows"] else []
    ev_h = 0
    if comp["evidence_rows"]:
        # Square: fixed tiles plus an evidence panel sized to its rows.
        tile_h = comp["tile_h"]
        gaps = [4 * GRID, 2 * GRID, 2 * GRID, 4 * GRID]

        def ev_height(n):
            return 3 * pad + cap("medium", "footer") + max(1, n) * row_h - GRID - 4

        fixed = footer_top - (m + lock_h) - comp["verdict_h"] - tile_h - sum(gaps)
        while shown and ev_height(len(shown)) > fixed:
            shown = shown[:-1]
        ev_h = ev_height(len(shown))
    spare = max(0, footer_top - (m + lock_h) - comp["verdict_h"] - tile_h - ev_h - sum(gaps))
    if comp["evidence_rows"]:
        # Square: keep the content block tight; leftover height sits above the footer.
        gaps = [g + min(spare // len(gaps), 2 * GRID) for g in gaps]
    else:
        gaps = [g + spare // len(gaps) for g in gaps]

    # Verdict panel: colour edge, glyph + word, sentence; calls and window on the right.
    # The sentence alone carries the session count, so it is not repeated on the right.
    v_y0 = m + lock_h + gaps[0]
    v_y1 = v_y0 + comp["verdict_h"]
    panel(inner_l, v_y0, inner_r, v_y1)
    ops.append(("rect", (inner_l, v_y0, inner_l + 3, v_y1), tone, None))
    v_cap = cap("bold", "verdict")
    v_base = v_y0 + pad + v_cap
    s_base = v_y1 - pad
    gx = inner_l + pad
    ops.append(("glyph", level, (gx, v_base - v_cap, gx + v_cap, v_base), tone))
    word_x = gx + v_cap + 2 * GRID
    word = VERDICT_WORDS[level]
    text(word_x, v_base, word, "bold", "verdict", tone)
    calls = _total_calls(report)
    meta = f"{calls:,} {_plural(calls, 'call')}  ·  {format_date_window(report)}"
    meta_w = min(width_of(meta, "regular", "label"), inner_w / 2 - pad)
    text(inner_r - pad, s_base, fit(meta, "regular", "label", meta_w), "regular", "label", DIM, "rs")
    sentence = f"All three present in {tri_count} of {total_sessions} {_plural(total_sessions, 'session')}"
    if 0 < tri_count < total_sessions:
        sentence += f" ({_format_pct(tri_pct)})"
    text(gx, s_base, fit(sentence, "regular", "label", inner_w - 2 * pad - meta_w - 3 * GRID),
         "regular", "label", FG)

    # Footer, pinned to the bottom margin under one hairline. Its text sits on the
    # same left and right edges as the panel text above (inner edge + pad).
    rule(inner_l, inner_r, footer_top)
    fx0, fx1 = inner_l + pad, inner_r - pad
    command = f"receiptd verify-card {json_name}"
    cmd_w = min(width_of(command, "mono", "footer"), (fx1 - fx0) / 2)
    text(fx1, prov_base, fit(command, "mono", "footer", cmd_w), "mono", "footer", ACCENT, "rs")
    text(fx0, prov_base, fit(FOOTER_SUMMARY, "regular", "footer", fx1 - fx0 - cmd_w - 3 * GRID),
         "regular", "footer", DIM)
    text(fx0, repo_base, fit(REPO_URL, "regular", "footer", fx1 - fx0), "regular", "footer", DIM)

    # Metric tiles: eyebrow, numeral + unit, coverage, bar, then the example.
    t_y0 = v_y1 + gaps[1]
    t_y1 = t_y0 + tile_h
    col_w = (inner_w - 2 * gutter) / 3
    for i, category in enumerate(CATEGORIES):
        x0 = round(inner_l + i * (col_w + gutter))
        x1 = round(inner_l + i * (col_w + gutter) + col_w)
        panel(x0, t_y0, x1, t_y1)
        tx, tw = x0 + pad, x1 - x0 - 2 * pad
        eb = t_y0 + pad + cap("medium", "footer")
        eyebrow(tx, eb, fit(CATEGORY_LABELS[category], "medium", "footer", tw - track * 20))
        count = report.counts.get(category, 0)
        numeral = f"{count:,}"
        nb = eb + 2 * GRID + cap("bold", "numeral")
        text(tx, nb, numeral, "bold", "numeral", FG)
        num_w = width_of(numeral, "bold", "numeral")
        unit = "call" if count == 1 else "calls"
        text(tx + num_w + GRID, nb, fit(unit, "regular", "label", tw - num_w - GRID), "regular", "label", DIM)
        seen_n = _session_vector_count(report, category)
        seen = f"Seen in {seen_n} of {total_sessions} {_plural(total_sessions, 'session')}"
        sb = nb + round(sizes["label"] * 1.75)
        text(tx, sb, fit(seen, "regular", "label", tw), "regular", "label", DIM)
        # Coverage bar only when it carries information: a partial share.
        bar_y = sb + GRID + 4
        share = (seen_n / total_sessions) if total_sessions else 0.0
        if 0 < share < 1:
            ops.append(("rect", (tx, bar_y, tx + tw, bar_y + 4), BORDER, None))
            ops.append(("rect", (tx, bar_y, tx + max(4, round(tw * share)), bar_y + 4), DIM, None))
        ex_base = t_y1 - pad
        rule(x0, x1, ex_base - cap("mono", "footer") - pad + 4)
        example = _example_for_category(report, category)
        if example == NO_HITS:
            text(tx, ex_base, "No hits", "regular", "footer", DIM)
        else:
            text(tx, ex_base, fit(example, "mono", "footer", tw), "mono", "footer", FG)

    # Square only: the extra height becomes an evidence table in its own panel.
    if comp["evidence_rows"]:
        e_y0 = t_y1 + gaps[2]
        e_y1 = e_y0 + ev_h
        panel(inner_l, e_y0, inner_r, e_y1)
        ex0, ex1 = inner_l + pad, inner_r - pad
        head = e_y0 + pad + cap("medium", "footer")
        eyebrow(ex0, head, "Evidence")
        if shown:
            eyebrow(ex1, head, f"{len(shown)} of {len(report.hits)}", anchor="rs")
        rule(inner_l, inner_r, head + pad - 4)
        rb = head + pad + row_h - GRID - 4
        cat_w = width_of("UNTRUSTED", "mono", "footer") + 4 * GRID
        tool_w = width_of("WebFetch", "mono", "footer") + 4 * GRID
        idx_w = width_of("#0000", "mono", "footer")
        if not shown:
            text(ex0, rb, NO_HITS, "regular", "footer", DIM)
        for hit in shown:
            text(ex0, rb, hit.category, "mono", "footer", DIM)
            text(ex0 + cat_w, rb, fit(hit.tool, "mono", "footer", tool_w - 2 * GRID), "mono", "footer", FG)
            target_w = ex1 - ex0 - cat_w - tool_w - idx_w - 3 * GRID
            text(ex0 + cat_w + tool_w, rb, fit(hit.target, "mono", "footer", target_w), "mono", "footer", FG)
            text(ex1, rb, f"#{hit.index}", "mono", "footer", DIM, "rs")
            rb += row_h
    return ops


def _draw_text(draw, x, y, value, font, color, anchor, tracking, size_key):
    """Draw text (optionally tracked) and return its measured bounds."""
    kw = _text_kwargs(size_key)
    if not tracking:
        draw.text((x, y), value, font=font, fill=color, anchor=anchor, **kw)
        return draw.textbbox((x, y), value, font=font, anchor=anchor, **kw)
    total = sum(draw.textlength(ch, font=font) + tracking for ch in value) - tracking
    cx = x - total if anchor == "rs" else x
    boxes = []
    for ch in value:
        draw.text((cx, y), ch, font=font, fill=color, anchor="ls")
        boxes.append(draw.textbbox((cx, y), ch, font=font, anchor="ls"))
        cx += draw.textlength(ch, font=font) + tracking
    return (min(b[0] for b in boxes), min(b[1] for b in boxes),
            max(b[2] for b in boxes), max(b[3] for b in boxes))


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
            _, (x0, y0, x1, y1), fill, stroke = op
            if stroke is None:
                draw.rectangle((x0, y0, x1 - 1, y1 - 1), fill=fill)
            else:
                draw.rounded_rectangle((x0, y0, x1 - 1, y1 - 1), radius=RADIUS, fill=fill, outline=stroke)
        elif kind == "text":
            _, (x, y), value, face, size_key, color, anchor, tracking = op
            if not value:
                continue
            font = _font(face, sizes[size_key])
            bounds.append((value, _draw_text(draw, x, y, value, font, color, anchor, tracking, size_key)))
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
            _, (x0, y0, x1, y1), fill, stroke = op
            if stroke is None:
                out.append(f'<rect x="{x0}" y="{y0}" width="{x1 - x0}" height="{y1 - y0}" fill="{_hex(fill)}"/>')
            else:
                out.append(
                    f'<rect x="{x0 + 0.5}" y="{y0 + 0.5}" width="{x1 - x0 - 1}" height="{y1 - y0 - 1}" '
                    f'rx="{RADIUS}" fill="{_hex(fill)}" stroke="{_hex(stroke)}"/>'
                )
        elif kind == "text":
            _, (x, y), value, face, size_key, color, anchor, tracking = op
            if not value:
                continue
            end = ' text-anchor="end"' if anchor == "rs" else ""
            spacing = f' letter-spacing="{tracking:g}"' if tracking else ""
            numeric = ' style="font-variant-numeric: tabular-nums"' if size_key == "numeral" else ""
            out.append(
                f'<text x="{x}" y="{y}" font-family="{SVG_FAMILIES[face]}" '
                f'font-size="{sizes[size_key]}" font-weight="{SVG_WEIGHTS[face]}"{end}{spacing}{numeric} '
                f'fill="{_hex(color)}" xml:space="preserve">{_svg_escape(value)}</text>'
            )
        elif kind == "glyph":
            _, level, (x0, y0, x1, y1), color = op
            if level == "GREEN":
                r = (x1 - x0) / 2
                out.append(f'<circle cx="{x0 + r:g}" cy="{y0 + r:g}" r="{r:g}" fill="{_hex(color)}"/>')
            else:
                pts = " ".join(f"{px:.2f},{py:.2f}" for px, py in _glyph_points(level, (x0, y0, x1, y1)))
                out.append(f'<polygon points="{pts}" fill="{_hex(color)}"/>')
                if level == "RED":
                    bx0, by0, bx1, by1 = _glyph_bar((x0, y0, x1, y1))
                    out.append(
                        f'<rect x="{bx0:.2f}" y="{by0:.2f}" width="{bx1 - bx0:.2f}" '
                        f'height="{by1 - by0:.2f}" fill="{_hex(PANEL)}"/>'
                    )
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
