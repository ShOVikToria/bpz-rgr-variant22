"""Розрахунок базових оцінок CVSS v3.1 для п'яти вразливостей Етапу 3 (Варіант 22)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cvss import base_score  # noqa: E402

STAGE3_VULNS: list[tuple[str, str, str, str]] = [
    ("V1", "Відсутність функціонального контролю доступу (MissingFunctionACUsers)", "CWE-862, CWE-269", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    ("V2", "Обхід перевірки підпису JWT (JWTVotesEndpoint)", "CWE-347, CWE-862", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H"),
    ("V3", "IDOR та Mass Assignment при редагуванні профілю (IDOREditOtherProfile)", "CWE-639, CWE-915", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N"),
    ("V4", "Горизонтальний IDOR під час перегляду чужого профілю (IDORViewOtherProfile)", "CWE-639", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    ("V5", "Незахищена автентифікаційна cookie spoof_auth (SpoofCookieAssignment)", "CWE-565, CWE-327", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
]


def risk_level(score: float) -> str:
    if score == 0.0:
        return "Немає"
    if score <= 3.9:
        return "Низький"
    if score <= 6.9:
        return "Середній"
    if score <= 8.9:
        return "Високий"
    return "Критичний"


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    lines = []
    for vid, name, cwe, vector in STAGE3_VULNS:
        score = base_score(vector)
        level = risk_level(score)
        lines.append(f"{vid} | {cwe:<18} | {vector:<44} | {score:<4.1f} | {level} | {name}")
    out = "\n".join(lines) + "\n"
    Path(__file__).resolve().parent.parent.joinpath("reports", "stage3_cvss.txt").write_text(out, encoding="utf-8")
    print(out, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
