"""Модульний генератор звіту РГР за вимогами ДСТУ 3008:2015 (Варіант 22).

Збирає існуючі файли docs/intro.md, docs/stage1.md ... docs/stage5.md,
docs/conclusions.md, docs/references.md, docs/appendices.md у єдиний
файл RGR_Variant22_Report.docx.
"""
from __future__ import annotations

import re
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Mm, Pt, RGBColor

BASE_DIR = Path(__file__).resolve().parent
OUTPUT_FILE = BASE_DIR / "RGR_Variant22_Report.docx"

SECTION_FILES = [
    "docs/intro.md",
    "docs/stage1.md",
    "docs/stage2.md",
    "docs/stage3.md",
    "docs/stage4.md",
    "docs/stage5.md",
    "docs/conclusions.md",
    "docs/references.md",
    "docs/appendices.md",
]

STRUCTURAL_UPPER_HEADINGS = {
    "ВСТУП",
    "ВИСНОВКИ",
    "ПЕРЕЛІК ПОСИЛАНЬ",
    "ДОДАТКИ",
}

FONT_MAIN = "Times New Roman"
FONT_CODE = "Consolas"
BLACK = RGBColor(0, 0, 0)
AMBER_DARK = RGBColor(0x92, 0x40, 0x0E)
GRAY_NOTE = RGBColor(0x55, 0x55, 0x55)

PRINTABLE_WIDTH_MM = 175.0  # A4 (210 мм) - 25 мм (ліворуч) - 10 мм (праворуч)


def set_run_font(
    run,
    name: str = FONT_MAIN,
    size_pt: float = 14.0,
    bold: bool = False,
    italic: bool = False,
    color: RGBColor = BLACK,
) -> None:
    """Налаштовує шрифтові параметри run включно з eastAsia/cs для сумісності Word."""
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


def configure_styles(doc: Document) -> None:
    """Налаштовує сторінку А4, поля ДСТУ 3008:2015, нумерацію та базові стилі."""
    section = doc.sections[0]
    section.page_width = Mm(210)
    section.page_height = Mm(297)
    section.left_margin = Mm(25)
    section.right_margin = Mm(10)
    section.top_margin = Mm(20)
    section.bottom_margin = Mm(20)
    section.header_distance = Mm(10)
    section.footer_distance = Mm(10)
    section.different_first_page_header_footer = True

    # Нумерація сторінок у правому верхньому куті (без титульного аркуша)
    header = section.header
    hp = header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hp.paragraph_format.first_line_indent = Mm(0)
    hp.paragraph_format.space_before = Pt(0)
    hp.paragraph_format.space_after = Pt(0)
    add_field(hp, "PAGE", size_pt=14.0)

    # Автоматичне оновлення полів (TOC) при відкритті документа в Word
    settings = doc.settings.element
    if settings.find(qn("w:updateFields")) is None:
        upd = OxmlElement("w:updateFields")
        upd.set(qn("w:val"), "true")
        settings.append(upd)

    # Базовий стиль Normal
    normal = doc.styles["Normal"]
    normal.font.name = FONT_MAIN
    normal.font.size = Pt(14)
    normal.font.color.rgb = BLACK
    normal.paragraph_format.line_spacing = 1.5
    normal.paragraph_format.space_before = Pt(0)
    normal.paragraph_format.space_after = Pt(0)
    normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    normal.paragraph_format.first_line_indent = Mm(12.5)
    r_fonts = normal.element.get_or_add_rPr().find(qn("w:rFonts"))
    if r_fonts is None:
        r_fonts = OxmlElement("w:rFonts")
        normal.element.get_or_add_rPr().insert(0, r_fonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        r_fonts.set(qn(attr), FONT_MAIN)

    # Стилі заголовків 1-3 рівня
    for level, (space_before, space_after) in [(1, (0, 12)), (2, (12, 6)), (3, (8, 4))]:
        style = doc.styles[f"Heading {level}"]
        style.font.name = FONT_MAIN
        style.font.size = Pt(14)
        style.font.bold = True
        style.font.color.rgb = BLACK
        pf = style.paragraph_format
        pf.line_spacing = 1.5
        pf.space_before = Pt(space_before)
        pf.space_after = Pt(space_after)
        pf.keep_with_next = True
        pf.first_line_indent = Mm(0) if level == 1 else Mm(12.5)
        pf.alignment = WD_ALIGN_PARAGRAPH.LEFT


def add_field(paragraph, field_text: str, size_pt: float = 14.0, dirty: bool = False) -> None:
    """Додає XML-поле Word (PAGE або TOC) у параграф."""
    run_begin = paragraph.add_run()
    set_run_font(run_begin, FONT_MAIN, size_pt)
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    if dirty:
        fld_begin.set(qn("w:dirty"), "true")
    run_begin._r.append(fld_begin)

    run_instr = paragraph.add_run()
    set_run_font(run_instr, FONT_MAIN, size_pt)
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" {field_text} "
    run_instr._r.append(instr)

    run_sep = paragraph.add_run()
    set_run_font(run_sep, FONT_MAIN, size_pt)
    fld_sep = OxmlElement("w:fldChar")
    fld_sep.set(qn("w:fldCharType"), "separate")
    run_sep._r.append(fld_sep)

    run_end = paragraph.add_run()
    set_run_font(run_end, FONT_MAIN, size_pt)
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run_end._r.append(fld_end)


def add_title_page(doc: Document) -> None:
    """Формує титульний аркуш за шаблоном Додатка А практикуму."""
    def centered_line(text: str, bold: bool = False, size: float = 14.0, space_after: float = 0.0):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.first_line_indent = Mm(0)
        p.paragraph_format.line_spacing = 1.15
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(space_after)
        r = p.add_run(text)
        set_run_font(r, FONT_MAIN, size, bold=bold)
        return p

    centered_line("МІНІСТЕРСТВО ОСВІТИ І НАУКИ УКРАЇНИ", bold=True, space_after=4)
    centered_line(
        "Національний технічний університет України\n"
        "«Київський політехнічний інститут імені Ігоря Сікорського»",
        bold=False,
        space_after=4,
    )
    centered_line("Факультет інформатики та обчислювальної техніки", space_after=2)
    centered_line("Кафедра інформатики та програмної інженерії", space_after=72)

    centered_line("ЗВІТ", bold=True, size=16.0, space_after=6)
    centered_line("з розрахунково-графічної роботи", bold=True, size=14.0, space_after=4)
    centered_line("з дисципліни «Безпека програмного забезпечення»", bold=False, size=14.0, space_after=10)
    centered_line(
        "Тема: «Аудит захищеності вебзастосунку OWASP WebGoat\n(профіль: контроль доступу)»",
        bold=True,
        size=14.0,
        space_after=8,
    )
    centered_line("Варіант 22", bold=True, size=14.0, space_after=84)

    # Блок підписів з вирівнюванням праворуч (лівий відступ 85 мм)
    for line in (
        "Виконала: здобувачка групи [ГРУПА]",
        "[ПІБ ЗДОБУВАЧКИ]",
        "",
        "Перевірив: [ПІБ ВИКЛАДАЧА]",
    ):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.first_line_indent = Mm(0)
        p.paragraph_format.left_indent = Mm(85)
        p.paragraph_format.line_spacing = 1.25
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(4)
        r = p.add_run(line)
        set_run_font(r, FONT_MAIN, 14.0)

    p_spacer = doc.add_paragraph()
    p_spacer.paragraph_format.first_line_indent = Mm(0)
    p_spacer.paragraph_format.space_before = Pt(48)
    p_spacer.paragraph_format.space_after = Pt(0)

    centered_line("Київ — 2026", bold=False, size=14.0, space_after=0)
    doc.add_page_break()


def collect_headings(md_files: list[Path]) -> list[tuple[int, str]]:
    """Збирає заголовки 1–3 рівнів із наявних Markdown-файлів (поза блоками коду)."""
    headings: list[tuple[int, str]] = []
    for path in md_files:
        in_code = False
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                continue
            m = re.match(r"^(#{1,3})\s+(.+)$", stripped)
            if m:
                headings.append((len(m.group(1)), m.group(2).strip()))
    return headings


def add_toc_page(doc: Document, md_files: list[Path]) -> None:
    """Додає сторінку ЗМІСТ із нативним полем TOC та актуальним переліком заголовків."""
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_title.paragraph_format.first_line_indent = Mm(0)
    p_title.paragraph_format.space_before = Pt(0)
    p_title.paragraph_format.space_after = Pt(12)
    set_run_font(p_title.add_run("ЗМІСТ"), FONT_MAIN, 14.0, bold=True)

    # Нативне поле змісту Word (оновлюється через F9 або при відкритті)
    p_toc = doc.add_paragraph()
    p_toc.paragraph_format.first_line_indent = Mm(0)
    p_toc.paragraph_format.space_after = Pt(6)
    add_field(p_toc, 'TOC \\o "1-3" \\h \\z \\u', size_pt=14.0, dirty=True)

    p_note = doc.add_paragraph()
    p_note.paragraph_format.first_line_indent = Mm(0)
    p_note.paragraph_format.line_spacing = 1.15
    p_note.paragraph_format.space_after = Pt(8)
    set_run_font(
        p_note.add_run(
            "Примітка: перед збереженням остаточного PDF натисніть на змісті правою кнопкою миші → "
            "«Оновити поле» (або F9) у Microsoft Word для автоматичної простановки номерів сторінок."
        ),
        FONT_MAIN,
        11.0,
        italic=True,
        color=GRAY_NOTE,
    )

    # Зручний попередній перелік наявних розділів у поточній збірці
    for level, title in collect_headings(md_files):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.first_line_indent = Mm(0)
        p.paragraph_format.left_indent = Mm((level - 1) * 6.0)
        p.paragraph_format.line_spacing = 1.2
        p.paragraph_format.space_before = Pt(2 if level == 1 else 0)
        p.paragraph_format.space_after = Pt(2)
        r = p.add_run(title)
        set_run_font(r, FONT_MAIN, 13.0 if level == 1 else 12.0, bold=(level == 1))

    doc.add_page_break()


INLINE_TOKEN_RE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)")


def add_inline_runs(paragraph, text: str, base_size: float = 14.0, base_bold: bool = False, color: RGBColor = BLACK) -> None:
    """Розбирає inline-розмітку (**жирний**, *курсив*, `код`) без втрати звичайного тексту."""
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


def set_cell_shading(cell, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    tc_pr.append(shd)


def set_cell_margins(cell, top: int = 80, bottom: int = 80, left: int = 110, right: int = 110) -> None:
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
    """Додає помітну кольорову рамку-плейсхолдер для скриншота, прив'язану до підпису нижче."""
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_table_borders(table, color="B45309", sz="12")
    cell = table.cell(0, 0)
    cell.width = Mm(PRINTABLE_WIDTH_MM)
    set_cell_shading(cell, "FFFBEB")
    set_cell_margins(cell, top=180, bottom=180, left=180, right=180)
    tr_pr = table.rows[0]._tr.get_or_add_trPr()
    tr_pr.append(OxmlElement("w:cantSplit"))

    p = cell.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.first_line_indent = Mm(0)
    p.paragraph_format.line_spacing = 1.25
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.keep_with_next = True
    set_run_font(p.add_run(text), FONT_MAIN, 12.0, bold=True, color=AMBER_DARK)


def add_code_block(doc: Document, lines: list[str]) -> None:
    """Додає моноширинний лістинг або дерево атак у сірій рамці."""
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_table_borders(table, color="CCCCCC", sz="4")
    cell = table.cell(0, 0)
    cell.width = Mm(PRINTABLE_WIDTH_MM)
    set_cell_shading(cell, "F4F4F4")
    set_cell_margins(cell, top=100, bottom=100, left=140, right=120)

    p = cell.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.first_line_indent = Mm(0)
    p.paragraph_format.line_spacing = 1.08
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    code_text = "\n".join(lines)
    set_run_font(p.add_run(code_text), FONT_CODE, 9.5, bold=False, color=BLACK)

    spacer = doc.add_paragraph()
    spacer.paragraph_format.first_line_indent = Mm(0)
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(4)


def parse_md_row(line: str) -> list[str]:
    parts = [c.strip() for c in line.strip().strip("|").split("|")]
    return parts


def add_markdown_table(doc: Document, raw_lines: list[str]) -> None:
    """Рендерить Markdown-таблицю у форматі ДСТУ із повтором шапки при переносі сторінки."""
    rows = [parse_md_row(ln) for ln in raw_lines if not re.match(r"^\s*\|[\s:\-\|]+\|\s*$", ln)]
    if not rows:
        return
    num_cols = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=num_cols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_table_borders(table, color="000000", sz="4")

    # Обчислюємо пропорційні ширини колонок за максимальною довжиною тексту
    max_lens = [6] * num_cols
    for r in rows:
        for idx, val in enumerate(r):
            clean_len = len(re.sub(r"[`*]", "", val))
            max_lens[idx] = max(max_lens[idx], min(clean_len, 45))
    total_len = sum(max_lens) or num_cols
    col_widths = [max(16.0, PRINTABLE_WIDTH_MM * (w / total_len)) for w in max_lens]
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
            set_cell_margins(cell, top=60, bottom=60, left=80, right=80)
            if r_idx == 0:
                set_cell_shading(cell, "EAEAEA")
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.first_line_indent = Mm(0)
            p.paragraph_format.line_spacing = 1.1
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            text_val = row_vals[c_idx] if c_idx < len(row_vals) else ""
            add_inline_runs(p, text_val, base_size=10.5, base_bold=(r_idx == 0))

    spacer = doc.add_paragraph()
    spacer.paragraph_format.first_line_indent = Mm(0)
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(6)


def render_markdown_file(doc: Document, path: Path, is_first_content_section: bool) -> bool:
    """Парсить один Markdown-файл розділу та додає його елементи до документа."""
    lines = path.read_text(encoding="utf-8").splitlines()
    i = 0
    first_h1_in_doc = is_first_content_section

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if not stripped:
            i += 1
            continue

        # 1. Блок коду ```
        if stripped.startswith("```"):
            i += 1
            code_lines: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            add_code_block(doc, code_lines)
            i += 1
            continue

        # 2. Таблиця | ... |
        if stripped.startswith("|") and "|" in stripped[1:]:
            tbl_lines: list[str] = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                tbl_lines.append(lines[i])
                i += 1
            add_markdown_table(doc, tbl_lines)
            continue

        # 3. Заголовки H1-H3
        m_hdr = re.match(r"^(#{1,3})\s+(.+)$", stripped)
        if m_hdr:
            level = len(m_hdr.group(1))
            title = m_hdr.group(2).strip()
            if level == 1:
                if not first_h1_in_doc:
                    doc.add_page_break()
                first_h1_in_doc = False
                p = doc.add_paragraph(style="Heading 1")
                is_structural = title.upper() in STRUCTURAL_UPPER_HEADINGS
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER if is_structural else WD_ALIGN_PARAGRAPH.LEFT
                p.paragraph_format.first_line_indent = Mm(0) if is_structural else Mm(12.5)
                p.paragraph_format.space_after = Pt(12)
                set_run_font(p.add_run(title), FONT_MAIN, 14.0, bold=True)
            elif level == 2:
                p = doc.add_paragraph(style="Heading 2")
                set_run_font(p.add_run(title), FONT_MAIN, 14.0, bold=True)
            else:
                p = doc.add_paragraph(style="Heading 3")
                set_run_font(p.add_run(title), FONT_MAIN, 14.0, bold=True)
            i += 1
            continue

        # 4. Блок вставки скриншота
        if stripped.startswith("[ВСТАВИТИ СКРИНШОТ:"):
            add_screenshot_box(doc, stripped)
            i += 1
            continue

        # 5. Підпис рисунка
        if stripped.startswith("Рисунок "):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.first_line_indent = Mm(0)
            p.paragraph_format.line_spacing = 1.25
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(10)
            add_inline_runs(p, stripped, base_size=14.0)
            i += 1
            continue

        # 6. Підпис таблиці
        if stripped.startswith("Таблиця "):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.first_line_indent = Mm(0)
            p.paragraph_format.line_spacing = 1.25
            p.paragraph_format.space_before = Pt(8)
            p.paragraph_format.space_after = Pt(4)
            p.paragraph_format.keep_with_next = True
            add_inline_runs(p, stripped, base_size=14.0)
            i += 1
            continue

        # 7. Маркований або нумерований список
        m_bullet = re.match(r"^[-*]\s+(.+)$", stripped)
        m_num = re.match(r"^(\d+\.)\s+(.+)$", stripped)
        if m_bullet or m_num:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Mm(18.0)
            p.paragraph_format.first_line_indent = Mm(-5.5)
            p.paragraph_format.line_spacing = 1.5
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(2)
            if m_bullet:
                set_run_font(p.add_run("– "), FONT_MAIN, 14.0)
                add_inline_runs(p, m_bullet.group(1), base_size=14.0)
            else:
                set_run_font(p.add_run(f"{m_num.group(1)} "), FONT_MAIN, 14.0)
                add_inline_runs(p, m_num.group(2), base_size=14.0)
            i += 1
            continue

        # 8. Звичайний абзац тексту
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
                or nxt.startswith("Рисунок ")
                or nxt.startswith("Таблиця ")
                or re.match(r"^[-*]\s+", nxt)
                or re.match(r"^\d+\.\s+", nxt)
            ):
                break
            para_parts.append(nxt)
            i += 1

        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.first_line_indent = Mm(12.5)
        p.paragraph_format.line_spacing = 1.5
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        add_inline_runs(p, " ".join(para_parts), base_size=14.0)

    return first_h1_in_doc


def build() -> Path:
    doc = Document()
    configure_styles(doc)
    add_title_page(doc)

    existing_files = [BASE_DIR / rel for rel in SECTION_FILES if (BASE_DIR / rel).exists()]
    add_toc_page(doc, existing_files)

    is_first = True
    for md_path in existing_files:
        is_first = render_markdown_file(doc, md_path, is_first)

    doc.save(OUTPUT_FILE)
    print(f"Звіт успішно зібрано: {OUTPUT_FILE}")
    print(f"Включено модулів ({len(existing_files)}): " + ", ".join(p.name for p in existing_files))
    return OUTPUT_FILE


if __name__ == "__main__":
    build()
