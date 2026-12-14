"""Pure-Python shields.io-style SVG security grade badge generator."""

from __future__ import annotations

from html import escape

_GRADE_COLORS = {
    "A+": "#16a34a",
    "A": "#22c55e",
    "A-": "#4ade80",
    "B+": "#84cc16",
    "B": "#eab308",
    "C": "#f59e0b",
    "D": "#f97316",
    "F": "#dc2626",
    "?": "#64748b",
}


def render_grade_badge(grade: str, score: int | None = None, *, label: str = "ScopeScan") -> str:
    """Return a crisp self-contained SVG badge for embedding in READMEs or status pages."""
    clean_grade = grade if grade in _GRADE_COLORS else "?"
    value = f"{clean_grade} ({score}/100)" if score is not None and clean_grade != "?" else "unscanned"
    color = _GRADE_COLORS[clean_grade]
    left_w = max(72, len(label) * 7 + 16)
    right_w = max(78, len(value) * 7 + 18)
    total_w = left_w + right_w
    left_x = left_w // 2
    right_x = left_w + (right_w // 2)
    esc_label = escape(label)
    esc_val = escape(value)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" role="img" '
        f'aria-label="{esc_label}: {esc_val}">'
        f"<title>{esc_label}: {esc_val}</title>"
        '<linearGradient id="s" x2="0" y2="100%">'
        '<stop offset="0" stop-color="#fff" stop-opacity=".12"/>'
        '<stop offset="1" stop-opacity=".12"/>'
        "</linearGradient>"
        f'<clipPath id="r"><rect width="{total_w}" height="20" rx="4" fill="#fff"/></clipPath>'
        '<g clip-path="url(#r)">'
        f'<rect width="{left_w}" height="20" fill="#0f172a"/>'
        f'<rect x="{left_w}" width="{right_w}" height="20" fill="{color}"/>'
        f'<rect width="{total_w}" height="20" fill="url(#s)"/>'
        "</g>"
        '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" '
        'text-rendering="geometricPrecision" font-size="11">'
        f'<text x="{left_x}" y="14" fill="#010101" fill-opacity=".3">{esc_label}</text>'
        f'<text x="{left_x}" y="13">{esc_label}</text>'
        f'<text x="{right_x}" y="14" fill="#010101" fill-opacity=".3">{esc_val}</text>'
        f'<text x="{right_x}" y="13" font-weight="bold">{esc_val}</text>'
        "</g>"
        "</svg>"
    )
