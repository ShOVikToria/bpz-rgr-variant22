"""Безпечно додає або оновлює розділ у наявному файлі RGR_Variant22_Report.docx.

Зберігає титульний аркуш, зміст, усі попередні розділи та вже вставлені рисунки.
Суворо дотримується форматування, налаштованого здобувачем:
- Times New Roman 14 пт, міжрядковий інтервал 1,5;
- вирівнювання по ширині (JUSTIFY) скрізь, включно із заголовками й підписами таблиць;
- відступ першого рядка 1,25 см (12,5 мм);
- без додаткових інтервалів до/після абзаців (0 пт) і без порожніх абзаців-відступів;
- лише рамки для скріншотів і підписи рисунків (Рисунок X.Y) — по центру без відступу.
"""
from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Mm, Pt, RGBColor

sys.path.insert(0, str(Path(__file__).resolve().parent))
from restyle_code import append_dark_code_paragraphs  # noqa: E402

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_PATH = BASE_DIR / "RGR_Variant22_Report.docx"

FONT_MAIN = "Times New Roman"
FONT_CODE = "Consolas"
BLACK = RGBColor(0, 0, 0)
AMBER_DARK = RGBColor(0x92, 0x40, 0x0E)
BLUE_DARK = RGBColor(0x1E, 0x3A, 0x8A)
PRINTABLE_WIDTH_MM = 175.0

INLINE_TOKEN_RE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)")


def set_run_font(
    run,
    name: str = FONT_MAIN,
    size_pt: float = 14.0,
    bold: bool = False,
    italic: bool = False,
    color: RGBColor = BLACK,
) -> None:
    run.font.name = name
    run.font.size = Pt(size_pt)
    run.bold = bold
    run.italic = italic
    run.font.color.rgb = color
    r_pr = run._element.get_or_add_rPr()
    r_fonts = r_pr.find(qn("w:rFonts"))
    if r_fonts is None:
        r_fonts = OxmlElement("w:rFonts")
        r_pr.insert(0, r_fonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        r_fonts.set(qn(attr), name)


def add_inline_runs(
    paragraph,
    text: str,
    base_size: float = 14.0,
    base_bold: bool = False,
    color: RGBColor = BLACK,
) -> None:
    pos = 0
    for m in INLINE_TOKEN_RE.finditer(text):
        if m.start() > pos:
            r = paragraph.add_run(text[pos : m.start()])
            set_run_font(r, FONT_MAIN, base_size, bold=base_bold, color=color)
        tok = m.group(0)
        if tok.startswith("**") and tok.endswith("**"):
            inner = tok[2:-2]
            if "`" in inner:
                add_inline_runs(paragraph, inner, base_size=base_size, base_bold=True, color=color)
            else:
                r = paragraph.add_run(inner)
                set_run_font(r, FONT_MAIN, base_size, bold=True, color=color)
        elif tok.startswith("`") and tok.endswith("`"):
            r = paragraph.add_run(tok[1:-1])
            code_size = min(base_size - 1.5, 11.5) if base_size >= 13 else max(base_size - 0.5, 9.0)
            set_run_font(r, FONT_CODE, code_size, bold=base_bold, color=color)
        elif tok.startswith("*") and tok.endswith("*"):
            r = paragraph.add_run(tok[1:-1])
            set_run_font(r, FONT_MAIN, base_size, bold=base_bold, italic=True, color=color)
        pos = m.end()
    if pos < len(text):
        r = paragraph.add_run(text[pos:])
        set_run_font(r, FONT_MAIN, base_size, bold=base_bold, color=color)


def apply_standard_pf(
    p,
    align: WD_ALIGN_PARAGRAPH = WD_ALIGN_PARAGRAPH.JUSTIFY,
    first_line_mm: float = 12.5,
    left_mm: float = 0.0,
    line_spacing: float = 1.5,
    keep_with_next: bool = False,
) -> None:
    pf = p.paragraph_format
    pf.alignment = align
    pf.first_line_indent = Mm(first_line_mm)
    pf.left_indent = Mm(left_mm)
    pf.line_spacing = line_spacing
    pf.space_before = Pt(0)
    pf.space_after = Pt(0)
    pf.keep_with_next = keep_with_next


def set_cell_shading(cell, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    tc_pr.append(shd)


def set_cell_margins(cell, top: int = 50, bottom: int = 50, left: int = 80, right: int = 80) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = OxmlElement("w:tcMar")
    for side, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tc_mar.append(node)
    tc_pr.append(tc_mar)


def set_table_borders(table, color: str = "000000", sz: str = "4") -> None:
    tbl_pr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:left w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:bottom w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:right w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:insideH w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:insideV w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f"</w:tblBorders>"
    )
    tbl_pr.append(borders)


def add_screenshot_box(doc: Document, text: str) -> None:
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_table_borders(table, color="B45309", sz="12")
    cell = table.cell(0, 0)
    cell.width = Mm(PRINTABLE_WIDTH_MM)
    set_cell_shading(cell, "FFFBEB")
    set_cell_margins(cell, top=140, bottom=140, left=160, right=160)
    tr_pr = table.rows[0]._tr.get_or_add_trPr()
    tr_pr.append(OxmlElement("w:cantSplit"))

    p = cell.paragraphs[0]
    apply_standard_pf(p, align=WD_ALIGN_PARAGRAPH.CENTER, first_line_mm=0.0, line_spacing=1.2, keep_with_next=True)
    set_run_font(p.add_run(text), FONT_MAIN, 12.0, bold=True, color=AMBER_DARK)


def add_protocol_box(doc: Document, text: str) -> None:
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_table_borders(table, color="1D4ED8", sz="8")
    cell = table.cell(0, 0)
    cell.width = Mm(PRINTABLE_WIDTH_MM)
    set_cell_shading(cell, "EFF6FF")
    set_cell_margins(cell, top=110, bottom=110, left=150, right=150)
    tr_pr = table.rows[0]._tr.get_or_add_trPr()
    tr_pr.append(OxmlElement("w:cantSplit"))

    p = cell.paragraphs[0]
    apply_standard_pf(p, align=WD_ALIGN_PARAGRAPH.JUSTIFY, first_line_mm=0.0, line_spacing=1.2, keep_with_next=False)
    set_run_font(p.add_run(text), FONT_MAIN, 12.0, bold=True, color=BLUE_DARK)


def add_code_block(doc: Document, lines: list[str], lang: str = "") -> None:
    append_dark_code_paragraphs(doc, lines, lang=lang)


def parse_md_row(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def add_markdown_table(doc: Document, raw_lines: list[str]) -> None:
    rows = [parse_md_row(ln) for ln in raw_lines if not re.match(r"^\s*\|[\s:\-\|]+\|\s*$", ln)]
    if not rows:
        return
    num_cols = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=num_cols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_table_borders(table, color="000000", sz="4")

    max_lens = [5] * num_cols
    for r in rows:
        for idx, val in enumerate(r):
            clean_len = len(re.sub(r"[`*]", "", val))
            max_lens[idx] = max(max_lens[idx], min(clean_len, 42))
    total_len = sum(max_lens) or num_cols
    col_widths = [max(14.0, PRINTABLE_WIDTH_MM * (w / total_len)) for w in max_lens]
    scale = PRINTABLE_WIDTH_MM / sum(col_widths)
    col_widths = [w * scale for w in col_widths]

    for r_idx, row_vals in enumerate(rows):
        row = table.rows[r_idx]
        tr_pr = row._tr.get_or_add_trPr()
        tr_pr.append(OxmlElement("w:cantSplit"))
        if r_idx == 0:
            tr_pr.append(OxmlElement("w:tblHeader"))
        for c_idx in range(num_cols):
            cell = row.cells[c_idx]
            cell.width = Mm(col_widths[c_idx])
            cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
            set_cell_margins(cell, top=50, bottom=50, left=70, right=70)
            if r_idx == 0:
                set_cell_shading(cell, "EAEAEA")
            p = cell.paragraphs[0]
            apply_standard_pf(p, align=WD_ALIGN_PARAGRAPH.LEFT, first_line_mm=0.0, line_spacing=1.08)
            text_val = row_vals[c_idx] if c_idx < len(row_vals) else ""
            add_inline_runs(p, text_val, base_size=10.0, base_bold=(r_idx == 0))


def remove_existing_section_from_h1(doc: Document, first_h1_title: str) -> None:
    """Якщо розділ із таким H1 уже є наприкінці документа, видаляє його (і все після) для чистої повторної генерації."""
    body = doc.element.body
    target_el = None
    for p in doc.paragraphs:
        if p.style.name == "Heading 1" and p.text.strip() == first_h1_title:
            target_el = p._p
            break
    if target_el is None:
        return

    children = list(body)
    idx = children.index(target_el)
    # Якщо безпосередньо перед цим H1 є параграф лише з розривом сторінки — видаляємо і його
    if idx > 0:
        prev = children[idx - 1]
        if prev.tag.endswith("}p") and not "".join(prev.itertext()).strip():
            idx -= 1
    for el in children[idx:]:
        if not el.tag.endswith("}sectPr"):
            body.remove(el)


def render_markdown_append(doc: Document, md_path: Path) -> None:
    lines = md_path.read_text(encoding="utf-8").splitlines()
    first_h1 = next(
        (ln.strip()[2:].strip() for ln in lines if ln.strip().startswith("# ") and not ln.strip().startswith("## ")),
        None,
    )
    if first_h1:
        remove_existing_section_from_h1(doc, first_h1)

    doc.add_page_break()
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped:
            i += 1
            continue

        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            i += 1
            code_lines: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            add_code_block(doc, code_lines, lang=lang)
            i += 1
            continue

        if stripped.startswith("|") and "|" in stripped[1:]:
            tbl_lines: list[str] = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                tbl_lines.append(lines[i])
                i += 1
            add_markdown_table(doc, tbl_lines)
            continue

        m_hdr = re.match(r"^(#{1,3})\s+(.+)$", stripped)
        if m_hdr:
            level = len(m_hdr.group(1))
            title = m_hdr.group(2).strip().replace("`", "")
            p = doc.add_paragraph(style=f"Heading {level}")
            is_structural = level == 1 and title.upper() in {"ВСТУП", "ВИСНОВКИ", "ПЕРЕЛІК ПОСИЛАНЬ", "ДОДАТКИ"}
            apply_standard_pf(
                p,
                align=WD_ALIGN_PARAGRAPH.CENTER if is_structural else WD_ALIGN_PARAGRAPH.JUSTIFY,
                first_line_mm=0.0 if is_structural else 12.5,
                line_spacing=1.5,
                keep_with_next=True,
            )
            set_run_font(p.add_run(title), FONT_MAIN, 14.0, bold=True)
            i += 1
            continue

        if stripped.startswith("[ВСТАВИТИ СКРИНШОТ:"):
            add_screenshot_box(doc, stripped)
            i += 1
            continue

        if stripped.startswith("[ВСТАВИТИ ВЛАСНИЙ ПРОТОКОЛ:"):
            add_protocol_box(doc, stripped)
            i += 1
            continue

        if stripped.startswith("Рисунок "):
            p = doc.add_paragraph()
            apply_standard_pf(p, align=WD_ALIGN_PARAGRAPH.CENTER, first_line_mm=0.0, line_spacing=1.5)
            add_inline_runs(p, stripped, base_size=14.0)
            i += 1
            continue

        if stripped.startswith("Таблиця "):
            p = doc.add_paragraph()
            apply_standard_pf(
                p,
                align=WD_ALIGN_PARAGRAPH.JUSTIFY,
                first_line_mm=12.5,
                line_spacing=1.5,
                keep_with_next=True,
            )
            add_inline_runs(p, stripped, base_size=14.0)
            i += 1
            continue

        m_bullet = re.match(r"^[-*]\s+(.+)$", stripped)
        m_num = re.match(r"^(\d+\.)\s+(.+)$", stripped)
        if m_bullet or m_num:
            p = doc.add_paragraph()
            apply_standard_pf(
                p,
                align=WD_ALIGN_PARAGRAPH.JUSTIFY,
                first_line_mm=-5.5,
                left_mm=18.0,
                line_spacing=1.5,
            )
            if m_bullet:
                set_run_font(p.add_run("– "), FONT_MAIN, 14.0)
                add_inline_runs(p, m_bullet.group(1), base_size=14.0)
            else:
                set_run_font(p.add_run(f"{m_num.group(1)} "), FONT_MAIN, 14.0)
                add_inline_runs(p, m_num.group(2), base_size=14.0)
            i += 1
            continue

        para_parts = [stripped]
        i += 1
        while i < len(lines):
            nxt = lines[i].strip()
            if (
                not nxt
                or nxt.startswith("#")
                or nxt.startswith("```")
                or nxt.startswith("|")
                or nxt.startswith("[ВСТАВИТИ СКРИНШОТ:")
                or nxt.startswith("[ВСТАВИТИ ВЛАСНИЙ ПРОТОКОЛ:")
                or nxt.startswith("Рисунок ")
                or nxt.startswith("Таблиця ")
                or re.match(r"^[-*]\s+", nxt)
                or re.match(r"^\d+\.\s+", nxt)
            ):
                break
            para_parts.append(nxt)
            i += 1

        p = doc.add_paragraph()
        apply_standard_pf(p, align=WD_ALIGN_PARAGRAPH.JUSTIFY, first_line_mm=12.5, line_spacing=1.5)
        add_inline_runs(p, " ".join(para_parts), base_size=14.0)


def main() -> int:
    if len(sys.argv) < 2:
        print("Використання: python tools/append_stage.py docs/stage2.md")
        return 1
    md_path = (BASE_DIR / sys.argv[1]).resolve() if not Path(sys.argv[1]).is_absolute() else Path(sys.argv[1])
    if not md_path.exists():
        print(f"Помилка: файл {md_path} не знайдено.")
        return 1
    if not REPORT_PATH.exists():
        print(f"Помилка: файл {REPORT_PATH} не знайдено.")
        return 1

    backup_path = BASE_DIR / f"RGR_Variant22_Report.backup_before_{md_path.stem}.docx"
    if not backup_path.exists():
        shutil.copy2(REPORT_PATH, backup_path)
        print(f"Створено резервну копію: {backup_path.name}")

    doc = Document(REPORT_PATH)
    settings = doc.settings.element
    if settings.find(qn("w:updateFields")) is None:
        upd = OxmlElement("w:updateFields")
        upd.set(qn("w:val"), "true")
        settings.append(upd)

    render_markdown_append(doc, md_path)
    doc.save(REPORT_PATH)
    print(f"Розділ із {md_path.name} успішно додано до {REPORT_PATH.name} (inline_shapes={len(doc.inline_shapes)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
