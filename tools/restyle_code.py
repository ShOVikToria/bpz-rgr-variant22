"""Уніфікує всі блоки коду у RGR_Variant22_Report.docx під темний стиль GitHub Dark (#121314).

Використовується як автономний скрипт для оновлення наявного звіту,
а також як спільний модуль підсвічування синтаксису для tools/append_stage.py.
"""
from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

from docx import Document
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Pt, RGBColor

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_PATH = BASE_DIR / "RGR_Variant22_Report.docx"
BACKUP_PATH = BASE_DIR / "RGR_Variant22_Report.backup_before_restyle.docx"

FONT_CODE = "Consolas"
CODE_SIZE_PT = 10.5
DARK_BG = "121314"

# Палітра GitHub Dark
C_BASE = RGBColor(0xC9, 0xD1, 0xD9)
C_COMMENT = RGBColor(0x8B, 0x94, 0x9E)
C_STRING = RGBColor(0xA5, 0xD6, 0xFF)
C_KEYWORD = RGBColor(0xFF, 0x7B, 0x72)
C_FUNC = RGBColor(0xD2, 0xA8, 0xFF)
C_KEY = RGBColor(0x7E, 0xE7, 0x87)
C_TYPE_NUM = RGBColor(0x79, 0xC0, 0xFF)

JAVA_KEYWORDS = {
    "public", "private", "protected", "static", "final", "class", "interface",
    "extends", "implements", "void", "boolean", "int", "long", "double", "return",
    "if", "else", "for", "while", "try", "catch", "finally", "throw", "throws",
    "new", "import", "package", "null", "true", "false", "this", "super",
}
JAVA_TYPES = {
    "String", "Object", "List", "Map", "Set", "ResponseEntity", "DisplayUser",
    "User", "AttackResult", "Jwt", "Claims", "UserProfile", "Jwts", "Boolean",
    "EncDec", "RandomStringUtils", "Collectors", "HttpStatus", "Optional",
    "MockMvc", "ResultActions", "Cookie", "MediaType",
}
JS_KEYWORDS = {
    "function", "const", "let", "var", "return", "if", "else", "then",
    "catch", "true", "false", "null", "undefined", "await", "async",
}
YAML_KEYWORDS = {"rules", "patterns", "pattern-either", "pattern-not", "pattern", "metavariable-regex"}

TOKEN_RE = re.compile(
    r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|@[A-Za-z_]\w*|\b[A-Za-z_]\w*\b|\b\d+(?:\.\d+)?\b)'
)


def set_code_run_font(run, color: RGBColor = C_BASE, bold: bool = False) -> None:
    run.font.name = FONT_CODE
    run.font.size = Pt(CODE_SIZE_PT)
    run.bold = bold
    run.italic = False
    run.font.color.rgb = color
    r_pr = run._element.get_or_add_rPr()
    r_fonts = r_pr.find(qn("w:rFonts"))
    if r_fonts is None:
        r_fonts = OxmlElement("w:rFonts")
        r_pr.insert(0, r_fonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        r_fonts.set(qn(attr), FONT_CODE)


def apply_dark_code_ppr(p_el) -> None:
    p_pr = p_el.find(qn("w:pPr"))
    if p_pr is None:
        p_pr = OxmlElement("w:pPr")
        p_el.insert(0, p_pr)
    for tag in ("w:shd", "w:spacing", "w:ind", "w:jc", "w:pBdr"):
        old = p_pr.find(qn(tag))
        if old is not None:
            p_pr.remove(old)

    p_pr.append(parse_xml(f'<w:shd {nsdecls("w")} w:val="clear" w:color="auto" w:fill="{DARK_BG}"/>'))
    p_pr.append(parse_xml(f'<w:spacing {nsdecls("w")} w:before="0" w:after="0" w:line="285" w:lineRule="atLeast"/>'))
    p_pr.append(parse_xml(f'<w:ind {nsdecls("w")} w:firstLine="0" w:left="0"/>'))
    p_pr.append(parse_xml(f'<w:jc {nsdecls("w")} w:val="left"/>'))


def _preserve_leading_spaces(line: str) -> str:
    stripped = line.lstrip(" ")
    lead = len(line) - len(stripped)
    if lead == 0:
        return line
    # Замінюємо кожен другий або всі початкові пробіли на \xa0, щоб Word не стискав відступи
    return ("\xa0 " * (lead // 2)) + ("\xa0" * (lead % 2)) + stripped


def _append_run(p, text: str, color: RGBColor, bold: bool = False) -> None:
    r = p.add_run(text)
    t_el = r._r.find(qn("w:t"))
    if t_el is not None:
        t_el.set(qn("xml:space"), "preserve")
    set_code_run_font(r, color=color, bold=bold)


def _tokenize_code_line(p, line: str, lang: str) -> None:
    line = _preserve_leading_spaces(line)
    if not line:
        _append_run(p, "", C_BASE)
        return

    # 1. Дерево атак / текстова схема
    if lang == "tree":
        m_meta = re.match(r"^(\s*)(Мета:)(.*)$", line)
        if m_meta:
            if m_meta.group(1):
                _append_run(p, m_meta.group(1), C_BASE)
            _append_run(p, m_meta.group(2), C_KEY, bold=True)
            _append_run(p, m_meta.group(3), C_STRING)
            return
        m_logic = re.match(r"^([\s│├└─]*)(AND|OR)(\s*)$", line)
        if m_logic:
            if m_logic.group(1):
                _append_run(p, m_logic.group(1), C_COMMENT)
            _append_run(p, m_logic.group(2), C_KEYWORD, bold=True)
            return
        pos = 0
        for m in re.finditer(r"(\[CAPEC-\d+\]|\[CWE-\d+\]|\[[^\]]+\]|├──|└──|│|Шлях \d+:)", line):
            if m.start() > pos:
                _append_run(p, line[pos : m.start()], C_BASE)
            tok = m.group(0)
            if tok in ("├──", "└──", "│"):
                _append_run(p, tok, C_COMMENT)
            elif tok.startswith("Шлях "):
                _append_run(p, tok, C_KEY, bold=True)
            else:
                _append_run(p, tok, C_TYPE_NUM)
            pos = m.end()
        if pos < len(line):
            _append_run(p, line[pos:], C_BASE)
        return

    # 2. Однорядкові коментарі // або #
    comment_idx = -1
    if lang in ("java", "js", "json"):
        idx = line.find("//")
        # Не сприймати https:// або http:// всередині рядків як коментар
        if idx != -1 and not re.search(r"https?:$", line[:idx]):
            in_q = (line[:idx].count('"') % 2 == 1) or (line[:idx].count("'") % 2 == 1)
            if not in_q:
                comment_idx = idx
    elif lang in ("yaml", "yml", "powershell", "bash", "sh"):
        idx = line.find("#")
        if idx != -1 and (line[:idx].count('"') % 2 == 0) and (line[:idx].count("'") % 2 == 0):
            comment_idx = idx

    code_part = line if comment_idx == -1 else line[:comment_idx]
    comment_part = "" if comment_idx == -1 else line[comment_idx:]

    # 3. YAML ключ: значення
    if lang in ("yaml", "yml"):
        m_kv = re.match(r"^([\s\xa0\-]*)([A-Za-z0-9_.-]+)(:)(\s*)(.*)$", code_part)
        if m_kv:
            if m_kv.group(1):
                _append_run(p, m_kv.group(1), C_BASE)
            _append_run(p, m_kv.group(2), C_KEY)
            _append_run(p, m_kv.group(3), C_BASE)
            if m_kv.group(4):
                _append_run(p, m_kv.group(4), C_BASE)
            val = m_kv.group(5)
            if val:
                color = C_STRING if (val.startswith('"') or val.startswith("'") or val.startswith("[")) else C_TYPE_NUM if val in (">", "|", "true", "false") else C_STRING
                _append_run(p, val, color)
            if comment_part:
                _append_run(p, comment_part, C_COMMENT)
            return

    # 4. Потік токенів Java / JS / JSON / загальний
    pos = 0
    for m in TOKEN_RE.finditer(code_part):
        if m.start() > pos:
            _append_run(p, code_part[pos : m.start()], C_BASE)
        tok = m.group(0)
        rest = code_part[m.end() :]
        if tok.startswith('"') or tok.startswith("'"):
            # JSON/JS ключ перед двокрапкою -> зелений, рядок -> світло-синій
            if re.match(r"^\s*:", rest):
                _append_run(p, tok, C_KEY)
            else:
                _append_run(p, tok, C_STRING)
        elif tok.startswith("@"):
            _append_run(p, tok, C_FUNC)
        elif tok in (JAVA_KEYWORDS if lang == "java" else JS_KEYWORDS):
            _append_run(p, tok, C_KEYWORD)
        elif lang == "java" and tok in JAVA_TYPES:
            _append_run(p, tok, C_TYPE_NUM)
        elif re.match(r"^\d+(?:\.\d+)?$", tok):
            _append_run(p, tok, C_TYPE_NUM)
        elif re.match(r"^\s*:", rest) and lang in ("js", "json"):
            _append_run(p, tok, C_KEY)
        elif rest.startswith("("):
            _append_run(p, tok, C_FUNC)
        else:
            _append_run(p, tok, C_BASE)
        pos = m.end()
    if pos < len(code_part):
        _append_run(p, code_part[pos:], C_BASE)
    if comment_part:
        _append_run(p, comment_part, C_COMMENT)


def detect_lang(text: str, hint: str = "") -> str:
    h = hint.strip().lower()
    if h in ("java", "yaml", "yml", "js", "javascript", "json", "powershell", "bash", "sh"):
        return "js" if h in ("javascript", "json") else h
    if "Мета:" in text and ("├──" in text or "└──" in text):
        return "tree"
    if "@GetMapping" in text or "@PostMapping" in text or "@PutMapping" in text or "public " in text or "EncDec" in text:
        return "java"
    if "fetch(" in text or '"userHash"' in text or '"admin"' in text:
        return "js"
    if "rules:" in text or "services:" in text:
        return "yaml"
    return "text"


def append_dark_code_paragraphs(doc: Document, lines: list[str], lang: str = "") -> None:
    """Додає в кінець документа послідовність темних параграфів коду (#121314, Consolas 10.5)."""
    detected = detect_lang("\n".join(lines), lang)
    for ln in lines:
        p = doc.add_paragraph()
        apply_dark_code_ppr(p._p)
        _tokenize_code_line(p, ln, detected)


def insert_dark_code_before_element(doc: Document, ref_el, lines: list[str], lang: str = "") -> None:
    """Вставляє темні параграфи коду безпосередньо перед заданим XML-вузлом тіла документа."""
    detected = detect_lang("\n".join(lines), lang)
    for ln in lines:
        p = doc.add_paragraph()
        apply_dark_code_ppr(p._p)
        _tokenize_code_line(p, ln, detected)
        ref_el.addprevious(p._p)


def restyle_existing_paragraph_as_code(p, lang: str = "js") -> None:
    raw = p.text.replace("\xa0", " ")
    # Очищаємо наявні runs у параграфі
    for child in list(p._p):
        if child.tag.endswith("}r"):
            p._p.remove(child)
    apply_dark_code_ppr(p._p)
    _tokenize_code_line(p, raw, lang)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    if not REPORT_PATH.exists():
        print(f"Помилка: {REPORT_PATH} не знайдено.")
        return 1

    if not BACKUP_PATH.exists():
        shutil.copy2(REPORT_PATH, BACKUP_PATH)
        print(f"Створено резервну копію: {BACKUP_PATH.name}")

    doc = Document(REPORT_PATH)
    body = doc.element.body

    # 1. Конвертуємо всі світло-сірі 1x1 таблиці коду (#F4F4F4) у темні параграфи (#121314)
    converted_tables = 0
    for tbl in list(doc.tables):
        if len(tbl.rows) == 1 and len(tbl.columns) == 1:
            shds = [el.get(qn("w:fill")) for el in tbl.cell(0, 0)._tc.iter() if el.tag.endswith("}shd")]
            if "F4F4F4" in shds:
                text = tbl.cell(0, 0).text
                lines = text.splitlines()
                insert_dark_code_before_element(doc, tbl._tbl, lines)
                body.remove(tbl._tbl)
                converted_tables += 1

    # 2. Знаходимо та стилізуємо користувацький блок перевірки V1 (fetch(...) .. } ]) у п. 3.1
    restyled_paras = 0
    start_idx = None
    end_idx = None
    for idx, p in enumerate(doc.paragraphs):
        t = p.text.strip()
        if start_idx is None and t.startswith('fetch("/WebGoat/access-control/users"'):
            start_idx = idx
        elif start_idx is not None and idx > start_idx and t == "} ]":
            end_idx = idx
            break

    if start_idx is not None and end_idx is not None:
        for idx in range(start_idx, end_idx + 1):
            restyle_existing_paragraph_as_code(doc.paragraphs[idx], lang="js")
            restyled_paras += 1

    doc.save(REPORT_PATH)
    print(f"Конвертовано таблиць коду (#F4F4F4 -> #121314): {converted_tables}")
    print(f"Перестилізовано параграфів виводу V1: {restyled_paras}")
    print(f"Збережено {REPORT_PATH.name} (inline_shapes={len(doc.inline_shapes)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
