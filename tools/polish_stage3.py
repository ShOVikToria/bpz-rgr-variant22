"""Полірує користувацькі HTTP-протоколи у Розділі 3 під темний стиль #121314 та маскує JSESSIONID."""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Mm, Pt, RGBColor

sys.path.insert(0, str(Path(__file__).resolve().parent))
from restyle_code import (  # noqa: E402
    C_BASE,
    C_KEY,
    C_KEYWORD,
    C_STRING,
    C_TYPE_NUM,
    _append_run,
    apply_dark_code_ppr,
    restyle_existing_paragraph_as_code,
)

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_PATH = BASE_DIR / "RGR_Variant22_Report.docx"
BACKUP_PATH = BASE_DIR / "RGR_Variant22_Report.backup_before_stage4_5.docx"


def style_http_line(p) -> None:
    raw = p.text.replace("\xa0", " ").strip()
    if "JSESSIONID=1BBF06C181DD21A7841AF6F1647C8FAD" in raw:
        raw = raw.replace("JSESSIONID=1BBF06C181DD21A7841AF6F1647C8FAD", "JSESSIONID=...")

    if raw.startswith(("{", "}", '"')):
        restyle_existing_paragraph_as_code(p, lang="json")
        return

    for child in list(p._p):
        if child.tag.endswith("}r"):
            p._p.remove(child)
    apply_dark_code_ppr(p._p)

    # HTTP request line: METHOD /path HTTP/1.1
    parts = raw.split(" ", 2)
    if parts[0] in ("GET", "POST", "PUT", "DELETE", "PATCH") and len(parts) >= 2:
        _append_run(p, parts[0] + " ", C_KEYWORD, bold=True)
        _append_run(p, parts[1], C_STRING)
        if len(parts) == 3:
            _append_run(p, " " + parts[2], C_TYPE_NUM)
        return

    # HTTP Header: Key: Value
    if ":" in raw and not raw.startswith("access_token="):
        k, v = raw.split(":", 1)
        _append_run(p, k + ":", C_KEY)
        _append_run(p, v, C_STRING)
        return

    _append_run(p, raw, C_BASE)


def set_prose_label(p, label: str) -> None:
    for child in list(p._p):
        if child.tag.endswith("}r"):
            p._p.remove(child)
    pf = p.paragraph_format
    pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pf.first_line_indent = Mm(12.5)
    pf.left_indent = Mm(0)
    pf.line_spacing = 1.5
    pf.space_before = Pt(0)
    pf.space_after = Pt(0)
    r = p.add_run(label)
    r.font.name = "Times New Roman"
    r.font.size = Pt(14)
    r.font.color.rgb = RGBColor(0, 0, 0)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    if not BACKUP_PATH.exists():
        shutil.copy2(REPORT_PATH, BACKUP_PATH)
        print(f"Створено резервну копію: {BACKUP_PATH.name}")

    doc = Document(REPORT_PATH)
    idx3 = next(i for i, p in enumerate(doc.paragraphs) if p.text.strip().startswith("3 РУЧНА ПЕРЕВІРКА"))

    # Спочатку розділяємо однорядкові "Запит: POST ..." та "Відповідь сервера (HTTP 200 OK): { ... }"
    to_split: list[tuple[int, str, str]] = []
    for i in range(idx3, len(doc.paragraphs)):
        t = doc.paragraphs[i].text.strip()
        if t.startswith("Запит: ") and len(t) > len("Запит: "):
            to_split.append((i, "Запит:", t[len("Запит:") :].strip()))
        elif t.startswith("Відповідь сервера (HTTP 200 OK): {"):
            to_split.append((i, "Відповідь сервера (HTTP 200 OK):", t[len("Відповідь сервера (HTTP 200 OK):") :].strip()))

    for idx, label, payload in reversed(to_split):
        p = doc.paragraphs[idx]
        set_prose_label(p, label)
        new_p = doc.add_paragraph(payload)
        p._p.addnext(new_p._p)

    # Перестилізовуємо всі HTTP/JSON параграфи в Розділі 3 у #121314
    count = 0
    in_sec3 = False
    for p in doc.paragraphs:
        t = p.text.strip()
        if t.startswith("3 РУЧНА ПЕРЕВІРКА"):
            in_sec3 = True
            continue
        if not in_sec3:
            continue
        is_http_or_json = (
            t.startswith(("POST /WebGoat/", "PUT /WebGoat/", "GET /WebGoat/", "Host: ", "Content-Type:", "Accept:", "Cookie:", "access_token=", "JSESSIONID=", "{", "}"))
            or (t.startswith('"') and ":" in t)
        )
        if is_http_or_json:
            style_http_line(p)
            count += 1

    doc.save(REPORT_PATH)
    print(f"Розділено однорядкових блоків: {len(to_split)} | Перестилізовано HTTP/JSON рядків: {count} | inline_shapes={len(doc.inline_shapes)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
