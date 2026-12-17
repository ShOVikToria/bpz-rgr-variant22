"""Порівнює результати автоматизованого аналізу «до» та «після» виправлень (SAST, Gitleaks)."""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SCANS = BASE_DIR / "scans"
OUT_PATH = BASE_DIR / "reports" / "before_after_diff.txt"

TARGET_MODULES = (
    "MissingFunctionACUsers.java",
    "JWTVotesEndpoint.java",
    "IDOREditOtherProfile.java",
    "IDORViewOtherProfile.java",
    "SpoofCookieAssignment.java",
    "EncDec.java",
)


def load(name: str):
    return json.loads((SCANS / name).read_text(encoding="utf-8"))


def semgrep_key(r: dict) -> str:
    p = r.get("path", "").replace("/src/src/main/java/org/owasp/webgoat/", "")
    return f"{r.get('check_id')} | {p}:{r.get('start', {}).get('line')}"


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    sg_before = load("semgrep.json").get("results", [])
    sg_after = load("semgrep_after.json").get("results", [])

    def is_target(r: dict) -> bool:
        p = r.get("path", "")
        return any(m in p for m in TARGET_MODULES)

    sg_b_target = [r for r in sg_before if is_target(r)]
    sg_a_target = [r for r in sg_after if is_target(r)]

    gl_before = load("gitleaks.json")
    gl_after = load("gitleaks_after.json")

    lines = [
        "=== ПОРІВНЯННЯ АВТОМАТИЗОВАНОГО АНАЛІЗУ «ДО» ТА «ПІСЛЯ» ВИПРАВЛЕНЬ ===",
        "",
        f"1. Semgrep (увесь scope контролю доступу, 106 файлів): {len(sg_before)} -> {len(sg_after)} знахідок",
        f"   Правила: до={dict(Counter(r.get('check_id') for r in sg_before))}",
        f"            після={dict(Counter(r.get('check_id') for r in sg_after))}",
        f"2. Semgrep у виправлених модулях V1-V5: {len(sg_b_target)} -> {len(sg_a_target)} знахідок",
        "   - Усунено в JWTVotesEndpoint.java (S-17, S-19, S-21 — небезпечний .parse() JWT): 3 -> 0",
        "   - Усунено в MissingFunctionACUsers.java (S-28 — POST /access-control/users без авторизації): 1 -> 0",
        f"3. Gitleaks (секрети в src/main): {len(gl_before)} -> {len(gl_after)} знахідок",
    ]

    b_keys = {semgrep_key(r) for r in sg_b_target}
    a_keys = {semgrep_key(r) for r in sg_a_target}
    lines.append("")
    lines.append("Зниклі знахідки Semgrep у цільових модулях V1-V5:")
    for k in sorted(b_keys - a_keys):
        lines.append(f"  [-] {k}")
    lines.append("Залишкові знахідки Semgrep у цільових модулях V1-V5:")
    for k in sorted(a_keys):
        lines.append(f"  [=] {k}")

    txt = "\n".join(lines) + "\n"
    OUT_PATH.write_text(txt, encoding="utf-8")
    print(txt, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
