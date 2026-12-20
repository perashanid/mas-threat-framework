"""Convert docs/report.md to docs/report.docx (headings, paragraphs, lists, pipe tables, figures, code)."""
from __future__ import annotations

import pathlib
import re

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC, OUT = ROOT / "docs" / "report.md", ROOT / "docs" / "report.docx"
INLINE = re.compile(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)")


def add_inline(par, text):
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**"):
            par.add_run(part[2:-2]).bold = True
        elif part.startswith("`"):
            r = par.add_run(part[1:-1]); r.font.name = "Consolas"; r.font.size = Pt(9)
        elif part.startswith("*") and len(part) > 2:
            par.add_run(part[1:-1]).italic = True
        else:
            par.add_run(part)


def table(doc, rows):
    cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows]
    cells = [c for c in cells if not all(re.fullmatch(r":?-{2,}:?", x) for x in c)]
    n = max(len(c) for c in cells)
    t = doc.add_table(rows=len(cells), cols=n)
    t.style = "Light Grid Accent 1"
    for i, row in enumerate(cells):
        for j in range(n):
            p = t.cell(i, j).paragraphs[0]
            add_inline(p, row[j] if j < len(row) else "")
            for r in p.runs:
                r.font.size = Pt(8.5)
                if i == 0:
                    r.bold = True
    doc.add_paragraph()


def build():
    doc = Document()
    st = doc.styles["Normal"]; st.font.name = "Calibri"; st.font.size = Pt(10.5)
    lines = SRC.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("```"):
            j = i + 1
            while j < len(lines) and not lines[j].startswith("```"):
                j += 1
            p = doc.add_paragraph()
            r = p.add_run("\n".join(lines[i + 1:j])); r.font.name = "Consolas"; r.font.size = Pt(8.5)
            i = j + 1; continue
        if ln.startswith("|"):
            j = i
            while j < len(lines) and lines[j].startswith("|"):
                j += 1
            table(doc, lines[i:j]); i = j; continue
        m = re.match(r"!\[[^\]]*\]\(([^)]+)\)", ln)
        if m:
            img = (SRC.parent / m.group(1)).resolve()
            if img.exists():
                doc.add_picture(str(img), width=Inches(6.3))
                doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            i += 1; continue
        h = re.match(r"(#{1,4})\s+(.*)", ln)
        if h:
            doc.add_heading(h.group(2), level=min(len(h.group(1)) - (1 if len(h.group(1)) > 1 else 0), 3) if len(h.group(1)) > 1 else 0)
            i += 1; continue
        b = re.match(r"\s*[*-]\s+(.*)", ln)
        if b:
            add_inline(doc.add_paragraph(style="List Bullet"), b.group(1)); i += 1; continue
        n = re.match(r"\s*\d+\.\s+(.*)", ln)
        if n:
            add_inline(doc.add_paragraph(style="List Number"), n.group(1)); i += 1; continue
        if not ln.strip():
            i += 1; continue
        para = [ln]
        while i + 1 < len(lines) and lines[i + 1].strip() and not re.match(r"(#|\||!\[|```|\s*[*-]\s|\s*\d+\.\s)", lines[i + 1]):
            i += 1; para.append(lines[i])
        p = doc.add_paragraph()
        add_inline(p, " ".join(s.strip() for s in para))
        if para[0].startswith("*Figure") or para[0].startswith("*Table"):
            for r in p.runs:
                r.font.size = Pt(9); r.font.color.rgb = RGBColor(0x66, 0x66, 0x66)
        i += 1
    doc.save(OUT)
    print("wrote", OUT)


if __name__ == "__main__":
    build()
