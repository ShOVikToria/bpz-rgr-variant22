"""Пакетне оцінювання загроз моделі OWASP WebGoat (Варіант 22) за метрикою CVSS v3.1."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cvss import base_score  # noqa: E402

CONTROL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

THREATS: list[tuple[str, str, str, str]] = [
    ("T-01", "E (Elevation of Privilege)", "P3 (MissingAC)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    ("T-02", "E (Elevation of Privilege)", "P4 (JWT)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H"),
    ("T-03", "E (Elevation of Privilege)", "P2 (IDOR)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N"),
    ("T-04", "I (Information Disclosure)", "P2 (IDOR)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    ("T-05", "I (Information Disclosure)", "P3 (MissingAC)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    ("T-06", "S (Spoofing)", "P5 (SpoofCookie)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    ("T-07", "S (Spoofing)", "P5 (HijackSession)", "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    ("T-08", "T (Tampering)", "P4 (JWT)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N"),
    ("T-09", "E (Elevation of Privilege)", "P1 (WebSecurityConfig)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N"),
    ("T-10", "I (Information Disclosure)", "P5 (Actuator)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    ("T-11", "I (Information Disclosure)", "D1 (HSQLDB)", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    ("T-12", "T (Tampering)", "D2 (mem:USER)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L"),
    ("T-13", "I (Information Disclosure)", "F1, F2 (HTTP потоки)", "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N"),
    ("T-14", "D (Denial of Service)", "D3 (LessonSession)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
    ("T-15", "R (Repudiation)", "D4, P2, P3 (Аудит)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"),
    ("T-16", "S (Spoofing)", "E1, F1 (Реєстрація)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L"),
]


def risk_level(score: float) -> str:
    """Перетворює числову оцінку CVSS v3.1 на якісний рівень ризику (табл. 2.3)."""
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

    ctrl = base_score(CONTROL_VECTOR)
    print(f"Контрольний вектор: {CONTROL_VECTOR} -> {ctrl}")
    assert ctrl == 9.8, f"Очікувано 9.8, отримано {ctrl}"
    print()

    header = f"{'ID':<5} | {'Категорія STRIDE':<26} | {'Елемент DFD':<22} | {'Вектор CVSS v3.1':<44} | {'Оцінка':<6} | {'Рівень'}"
    print(header)
    print("-" * len(header))

    high_count = 0
    for tid, stride, elem, vector in THREATS:
        score = base_score(vector)
        level = risk_level(score)
        if score >= 7.0:
            high_count += 1
        print(f"{tid:<5} | {stride:<26} | {elem:<22} | {vector:<44} | {score:<6.1f} | {level}")

    print("-" * len(header))
    print(f"Усього загроз: {len(THREATS)} | Загроз високого/критичного ризику (CVSS >= 7.0): {high_count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
