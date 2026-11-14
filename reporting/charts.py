"""Tiny inline-SVG charts. No scripts, no images, no external resources.

All text is escaped; colours come from CSS classes in aurix_report.css so the
charts follow the report theme. Sizes are in CSS pixels (96 dpi) and the SVG
scales with its container (``width:100%``), so a 325-px chart fills a half
column and a 673-px chart fills the full text width of an A4 page.
"""
from __future__ import annotations

from markupsafe import Markup, escape


def _fmt(n) -> str:
    return f"{int(n):,}"


def _trim(text: str, limit: int) -> str:
    text = str(text)
    return text if len(text) <= limit else text[: max(1, limit - 1)] + "…"


def hbar(items, *, width: int = 325, label_chars: int = 26, label_w: int | None = None,
         row_h: int = 17, title: str = "Bar chart", max_items: int = 10) -> Markup:
    """Horizontal bars. ``items``: iterable of (label, value)."""
    rows = [(str(l), max(0, int(v))) for l, v in list(items)[:max_items]]
    if not rows:
        return Markup("")
    label_w = label_w or int(width * 0.40)
    value_w = 52
    track = max(20, width - label_w - value_w - 6)
    top = max(v for _, v in rows) or 1
    height = row_h * len(rows) + 2
    parts = [f'<svg class="ch" viewBox="0 0 {width} {height}" width="100%" role="img" '
             f'aria-label="{escape(title)}" preserveAspectRatio="xMinYMin meet"><title>{escape(title)}</title>']
    for i, (label, value) in enumerate(rows):
        y = i * row_h + 1
        w = max(1.5, track * value / top) if value else 0
        parts.append(
            f'<text class="ch-lbl" x="0" y="{y + 11}">{escape(_trim(label, label_chars))}</text>'
            f'<rect class="ch-track" x="{label_w}" y="{y + 3}" width="{track}" height="8" rx="2"/>'
            f'<rect class="ch-bar" x="{label_w}" y="{y + 3}" width="{w:.1f}" height="8" rx="2"/>'
            f'<text class="ch-val" x="{width}" y="{y + 11}" text-anchor="end">{_fmt(value)}</text>')
    parts.append("</svg>")
    return Markup("".join(parts))


def columns(series, *, width: int = 673, height: int = 128, earlier: int = 0,
            label_fn=None, title: str = "Activity over time") -> Markup:
    """Vertical columns. ``series``: list of (period_label, value); optional 'Earlier' bucket."""
    bars = [(str(l), max(0, int(v))) for l, v in series]
    if earlier:
        bars.insert(0, ("Earlier", int(earlier)))
    if not bars:
        return Markup("")
    label_fn = label_fn or (lambda s: s)
    top = max(v for _, v in bars) or 1
    left, right, base_pad, head = 6, 6, 22, 16
    plot_h = height - base_pad - head
    slot = (width - left - right) / len(bars)
    bw = min(34.0, slot * 0.62)
    parts = [f'<svg class="ch" viewBox="0 0 {width} {height}" width="100%" role="img" '
             f'aria-label="{escape(title)}" preserveAspectRatio="xMinYMin meet"><title>{escape(title)}</title>',
             f'<line class="ch-axis" x1="{left}" y1="{head + plot_h}" x2="{width - right}" y2="{head + plot_h}"/>']
    for i, (label, value) in enumerate(bars):
        cx = left + slot * (i + 0.5)
        h = (plot_h * value / top) if value else 0
        y = head + plot_h - h
        cls = "ch-bar ch-muted" if label == "Earlier" else "ch-bar"
        if value:
            parts.append(f'<rect class="{cls}" x="{cx - bw / 2:.1f}" y="{y:.1f}" width="{bw:.1f}" '
                         f'height="{max(1.5, h):.1f}" rx="2"/>')
            parts.append(f'<text class="ch-val" x="{cx:.1f}" y="{y - 3:.1f}" text-anchor="middle">{_fmt(value)}</text>')
        else:
            parts.append(f'<line class="ch-axis" x1="{cx - 4:.1f}" y1="{head + plot_h}" x2="{cx + 4:.1f}" y2="{head + plot_h}"/>')
        parts.append(f'<text class="ch-lbl" x="{cx:.1f}" y="{height - 6}" text-anchor="middle">'
                     f'{escape(_trim(label_fn(label), 8))}</text>')
    parts.append("</svg>")
    return Markup("".join(parts))


def stacked(parts_in, *, width: int = 673, height: int = 14, title: str = "Distribution") -> Markup:
    """Single 100% stacked bar. ``parts_in``: list of (label, value, css_class)."""
    segs = [(str(l), max(0, int(v)), c) for l, v, c in parts_in if int(v) > 0]
    total = sum(v for _, v, _ in segs)
    if not total:
        return Markup("")
    out = [f'<svg class="ch" viewBox="0 0 {width} {height}" width="100%" role="img" '
           f'aria-label="{escape(title)}" preserveAspectRatio="none"><title>{escape(title)}</title>']
    x = 0.0
    for label, value, cls in segs:
        w = width * value / total
        out.append(f'<rect class="{escape(cls)}" x="{x:.2f}" y="0" width="{max(0.5, w - 1):.2f}" height="{height}">'
                   f'<title>{escape(label)}: {_fmt(value)}</title></rect>')
        x += w
    out.append("</svg>")
    return Markup("".join(out))


def meter(value, total, *, width: int = 325, height: int = 10, title: str = "Progress") -> Markup:
    """Progress bar for coverage-style figures."""
    try:
        frac = 0.0 if not total else max(0.0, min(1.0, float(value) / float(total)))
    except (TypeError, ValueError, ZeroDivisionError):
        frac = 0.0
    return Markup(
        f'<svg class="ch" viewBox="0 0 {width} {height}" width="100%" role="img" aria-label="{escape(title)}" '
        f'preserveAspectRatio="none"><title>{escape(title)}</title>'
        f'<rect class="ch-track" x="0" y="0" width="{width}" height="{height}" rx="3"/>'
        f'<rect class="ch-bar" x="0" y="0" width="{width * frac:.1f}" height="{height}" rx="3"/></svg>')
