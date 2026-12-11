"""A small PDF writer (no extra packages): text, rectangles, lines, wrapped
paragraphs, tables and simple bar charts on A4 pages, using the built-in
Helvetica fonts. Coordinates passed to the drawing helpers are measured from the
top-left corner in points (1/72 inch)."""

from __future__ import annotations

import zlib
from typing import Iterable, Sequence

A4 = (595.0, 842.0)
MARGIN = 48.0

Color = tuple[float, float, float]
INK: Color = (0.11, 0.13, 0.18)
MUTED: Color = (0.42, 0.45, 0.52)
LINE: Color = (0.85, 0.87, 0.91)
BRAND: Color = (0.05, 0.38, 0.64)
SEVERITY: dict[str, Color] = {
    "critical": (0.80, 0.16, 0.20), "high": (0.90, 0.47, 0.10), "medium": (0.85, 0.68, 0.10), "low": (0.20, 0.62, 0.36),
}
SERIES: list[Color] = [(0.05, 0.38, 0.64), (0.45, 0.30, 0.75), (0.10, 0.55, 0.50), (0.85, 0.47, 0.10), (0.70, 0.20, 0.40)]

# Approximate Helvetica advance widths (per 1000 units) for layout.
_NARROW = set("ijl.,:;!|'`I")
_WIDE = set("mwMW@%")


def _char_width(ch: str, bold: bool) -> float:
    if ch in _NARROW:
        w = 278
    elif ch in _WIDE:
        w = 833
    elif ch == " ":
        w = 278
    elif ch.isupper():
        w = 667
    elif ch.isdigit():
        w = 556
    else:
        w = 540
    return w * (1.06 if bold else 1.0)


def text_width(text: str, size: float, bold: bool = False) -> float:
    return sum(_char_width(ch, bold) for ch in text) * size / 1000


def _escape(text: str) -> bytes:
    replacements = {"\u2013": "-", "\u2014": "-", "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u2026": "...",
                    "\u2192": "->", "\u2265": ">=", "\u2264": "<=", "\u00b7": "\u00b7", "\u2713": "v", "\u2022": "\u2022"}
    clean = "".join(replacements.get(ch, ch) for ch in text)
    data = clean.encode("cp1252", errors="replace")
    return data.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)").replace(b"\r", b"").replace(b"\n", b" ")


def wrap(text: str, size: float, width: float, bold: bool = False) -> list[str]:
    lines: list[str] = []
    for paragraph in str(text).split("\n"):
        words = paragraph.split(" ")
        current = ""
        for word in words:
            candidate = f"{current} {word}".strip()
            if text_width(candidate, size, bold) <= width or not current:
                current = candidate
                while text_width(current, size, bold) > width and len(current) > 1:  # very long word
                    cut = max(1, int(len(current) * width / text_width(current, size, bold)) - 1)
                    lines.append(current[:cut])
                    current = current[cut:]
            else:
                lines.append(current)
                current = word
        lines.append(current)
    return lines


class PDF:
    def __init__(self, title: str = "Report", footer: str = "") -> None:
        self.title = title
        self.footer = footer
        self.pages: list[list[bytes]] = []
        self.y = MARGIN
        self.new_page()

    # ------------------------------------------------------------------ primitives
    @property
    def ops(self) -> list[bytes]:
        return self.pages[-1]

    def new_page(self) -> None:
        self.pages.append([])
        self.y = MARGIN

    def _y(self, top: float) -> float:
        return A4[1] - top

    def text(self, x: float, top: float, value: str, size: float = 10, bold: bool = False, color: Color = INK) -> None:
        font = "F2" if bold else "F1"
        r, g, b = color
        self.ops.append(b"BT /%s %.1f Tf %.3f %.3f %.3f rg %.2f %.2f Td (%s) Tj ET" % (
            font.encode(), size, r, g, b, x, self._y(top) - size * 0.8, _escape(value)))

    def rect(self, x: float, top: float, w: float, h: float, fill: Color | None = None, stroke: Color | None = None, lw: float = 0.6) -> None:
        cmd = []
        if fill:
            cmd.append(b"%.3f %.3f %.3f rg" % fill)
        if stroke:
            cmd.append(b"%.3f %.3f %.3f RG %.2f w" % (*stroke, lw))
        op = b"B" if fill and stroke else b"f" if fill else b"S"
        cmd.append(b"%.2f %.2f %.2f %.2f re %s" % (x, self._y(top) - h, w, h, op))
        self.ops.append(b" ".join(cmd))

    def line(self, x1: float, top1: float, x2: float, top2: float, color: Color = LINE, lw: float = 0.6) -> None:
        self.ops.append(b"%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S" % (*color, lw, x1, self._y(top1), x2, self._y(top2)))

    def circle(self, cx: float, ctop: float, r: float, fill: Color) -> None:
        k = 0.5523 * r
        y = self._y(ctop)
        self.ops.append(b"%.3f %.3f %.3f rg %.2f %.2f m %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c "
                        b"%.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c f" % (
                            *fill, cx + r, y, cx + r, y + k, cx + k, y + r, cx, y + r, cx - k, y + r, cx - r, y + k, cx - r, y,
                            cx - r, y - k, cx - k, y - r, cx, y - r, cx + k, y - r, cx + r, y - k, cx + r, y))

    # ------------------------------------------------------------------ flow layout
    @property
    def width(self) -> float:
        return A4[0] - 2 * MARGIN

    def ensure(self, height: float) -> None:
        if self.y + height > A4[1] - MARGIN - 20:
            self.new_page()

    def space(self, h: float = 8) -> None:
        self.y += h

    def heading(self, value: str, size: float = 14) -> None:
        self.ensure(size + 30)
        self.space(6)
        self.text(MARGIN, self.y, value, size, bold=True, color=BRAND)
        self.y += size + 4
        self.line(MARGIN, self.y, A4[0] - MARGIN, self.y, LINE, 0.8)
        self.y += 8

    def para(self, value: str, size: float = 9.5, color: Color = INK, bold: bool = False, indent: float = 0) -> None:
        for row in wrap(value, size, self.width - indent, bold):
            self.ensure(size + 4)
            self.text(MARGIN + indent, self.y, row, size, bold, color)
            self.y += size + 3.5

    def bullets(self, items: Iterable[str], size: float = 9.5) -> None:
        for item in items:
            rows = wrap(item, size, self.width - 14)
            for k, row in enumerate(rows):
                self.ensure(size + 4)
                if k == 0:
                    self.text(MARGIN + 2, self.y, "\u2022", size, color=BRAND)
                self.text(MARGIN + 14, self.y, row, size)
                self.y += size + 3.5
            self.y += 1.5

    def key_values(self, pairs: Sequence[tuple[str, str]], columns: int = 2, size: float = 9) -> None:
        col_w = self.width / columns
        for start in range(0, len(pairs), columns):
            row = pairs[start:start + columns]
            heights = []
            for k, (key, value) in enumerate(row):
                lines = wrap(str(value), size, col_w - 12)
                heights.append(len(lines))
            h = (max(heights) * (size + 3)) + size + 8
            self.ensure(h)
            for k, (key, value) in enumerate(row):
                x = MARGIN + k * col_w
                self.text(x, self.y, key.upper(), 7, bold=True, color=MUTED)
                for n, line in enumerate(wrap(str(value), size, col_w - 12)):
                    self.text(x, self.y + 10 + n * (size + 3), line, size)
            self.y += h

    def table(self, headers: Sequence[str], rows: Sequence[Sequence[str]], widths: Sequence[float], size: float = 8.5,
              row_colors: Sequence[Color | None] | None = None) -> None:
        total = sum(widths)
        widths = [w * self.width / total for w in widths]
        self.ensure(40)
        self.rect(MARGIN, self.y, self.width, 16, fill=(0.94, 0.96, 0.98))
        x = MARGIN
        for header, w in zip(headers, widths):
            self.text(x + 4, self.y + 4, header.upper(), 7, bold=True, color=MUTED)
            x += w
        self.y += 18
        for index, row in enumerate(rows):
            cells = [wrap(str(cell), size, w - 8) for cell, w in zip(row, widths)]
            h = max(len(c) for c in cells) * (size + 2.5) + 6
            if self.y + h > A4[1] - MARGIN - 20:
                self.new_page()
            x = MARGIN
            accent = row_colors[index] if row_colors and index < len(row_colors) else None
            if accent:
                self.rect(MARGIN, self.y - 1, 2.5, h - 2, fill=accent)
            for lines, w in zip(cells, widths):
                for n, line in enumerate(lines):
                    self.text(x + 5, self.y + 2 + n * (size + 2.5), line, size)
                x += w
            self.y += h
            self.line(MARGIN, self.y - 2, A4[0] - MARGIN, self.y - 2, LINE, 0.4)
        self.y += 6

    def hbar_chart(self, title: str, labels: Sequence[str], values: Sequence[float], *, max_value: float | None = None,
                   colors: Sequence[Color] | None = None, suffix: str = "", label_width: float = 150) -> None:
        n = max(1, len(labels))
        h = 22 + n * 17
        self.ensure(h + 10)
        self.text(MARGIN, self.y, title, 9.5, bold=True)
        top = self.y + 16
        peak = max_value or max(list(values) + [1])
        bar_w = self.width - label_width - 40
        for k, (label, value) in enumerate(zip(labels, values)):
            y = top + k * 17
            shown = label if text_width(label, 8) < label_width - 6 else label[: int(len(label) * (label_width - 12) / text_width(label, 8))] + "..."
            self.text(MARGIN, y + 2, shown, 8, color=MUTED)
            self.rect(MARGIN + label_width, y, bar_w, 11, fill=(0.95, 0.96, 0.97))
            color = (colors[k] if colors and k < len(colors) else SERIES[0])
            self.rect(MARGIN + label_width, y, max(1.5, bar_w * min(1.0, value / peak)), 11, fill=color)
            self.text(MARGIN + label_width + bar_w + 6, y + 1.5, f"{value:g}{suffix}", 8)
        self.y = top + n * 17 + 8

    def column_chart(self, title: str, categories: Sequence[str], series: dict[str, Sequence[float]], colors: dict[str, Color],
                     height: float = 130) -> None:
        self.ensure(height + 50)
        self.text(MARGIN, self.y, title, 9.5, bold=True)
        top = self.y + 18
        totals = [sum(values[i] for values in series.values()) for i in range(len(categories))]
        peak = max(totals + [1])
        steps = 4
        for s in range(steps + 1):
            gy = top + height - height * s / steps
            self.line(MARGIN + 28, gy, A4[0] - MARGIN, gy, LINE, 0.4)
            self.text(MARGIN, gy - 4, f"{peak * s / steps:.0f}", 7, color=MUTED)
        slot = (self.width - 34) / max(1, len(categories))
        for i, category in enumerate(categories):
            x = MARGIN + 32 + i * slot + slot * 0.2
            base = top + height
            for name, values in series.items():
                h = height * values[i] / peak
                if h > 0:
                    self.rect(x, base - h, slot * 0.6, h, fill=colors[name])
                    base -= h
            self.text(x, top + height + 4, category, 7, color=MUTED)
        legend_y = top + height + 18
        x = MARGIN + 32
        for name in series:
            self.rect(x, legend_y + 1, 8, 8, fill=colors[name])
            self.text(x + 11, legend_y, name, 7.5, color=MUTED)
            x += text_width(name, 7.5) + 26
        self.y = legend_y + 18

    # ------------------------------------------------------------------ output
    def output(self) -> bytes:
        total = len(self.pages)
        for number, ops in enumerate(self.pages, start=1):
            ops.append(b"%.3f %.3f %.3f RG 0.5 w %.2f %.2f m %.2f %.2f l S" % (*LINE, MARGIN, 34, A4[0] - MARGIN, 34))
            ops.append(b"BT /F1 7.5 Tf %.3f %.3f %.3f rg %.2f 22 Td (%s) Tj ET" % (*MUTED, MARGIN, _escape(self.footer or self.title)))
            label = f"Page {number} of {total}"
            ops.append(b"BT /F1 7.5 Tf %.3f %.3f %.3f rg %.2f 22 Td (%s) Tj ET" % (*MUTED, A4[0] - MARGIN - text_width(label, 7.5), _escape(label)))
        objects: list[bytes] = []
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        kids = " ".join(f"{5 + 2 * i} 0 R" for i in range(total)).encode()
        objects.append(b"<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, total))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        for i, ops in enumerate(self.pages):
            content = zlib.compress(b"\n".join(ops))
            objects.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                           b"/Contents %d 0 R >>" % (A4[0], A4[1], 6 + 2 * i))
            objects.append(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(content) + content + b"\nendstream")
        info_id = len(objects) + 1
        objects.append(b"<< /Title (%s) /Producer (Ransomware Defense Platform) >>" % _escape(self.title))
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for number, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % number + obj + b"\nendobj\n"
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
        for offset in offsets:
            out += b"%010d 00000 n \n" % offset
        out += b"trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, info_id, xref)
        return bytes(out)
