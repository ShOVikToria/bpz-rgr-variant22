"""Агрегатор результатів автоматизованого аналізу (SAST, SCA/SBOM, Gitleaks) для РГР (Варіант 22)."""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SCANS_DIR = BASE_DIR / "scans"
SUMMARY_PATH = BASE_DIR / "reports" / "scans_summary.txt"


def load_json(path: Path):
    if not path.exists():
        return None
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return None
    return json.loads(text)


def summarize_semgrep(lines: list[str]) -> None:
    data = load_json(SCANS_DIR / "semgrep.json")
    lines.append("=== 1. SAST (Semgrep) ===")
    if not data:
        lines.append("Файл scans/semgrep.json відсутній або порожній.")
        return

    results = data.get("results", [])
    errors = data.get("errors", [])
    by_sev = Counter(r.get("extra", {}).get("severity", "UNKNOWN") for r in results)
    by_rule = Counter(r.get("check_id", "") for r in results)
    lines.append(f"Усього знахідок: {len(results)} | Помилок сканера: {len(errors)}")
    lines.append(f"Розподіл за рівнем: {dict(by_sev)}")
    lines.append("Розподіл за правилами:")
    for rule, cnt in by_rule.most_common():
        lines.append(f"  - {rule}: {cnt}")
    lines.append("")
    lines.append("Детальний перелік знахідок Semgrep:")
    for idx, r in enumerate(results, 1):
        check_id = r.get("check_id", "")
        path = r.get("path", "").replace("/src/", "")
        line = r.get("start", {}).get("line", 0)
        extra = r.get("extra", {})
        sev = extra.get("severity", "")
        meta = extra.get("metadata", {})
        cwe = meta.get("cwe", [])
        cwe_str = ", ".join(cwe) if isinstance(cwe, list) else str(cwe)
        snippet = (extra.get("lines", "") or "").strip().splitlines()[0] if extra.get("lines") else ""
        msg = (extra.get("message", "") or "").replace("\n", " ").strip()
        lines.append(f"[S-{idx:02d}] {sev} | {check_id} | {path}:{line} | CWE: {cwe_str or '-'}")
        lines.append(f"       Фрагмент: {snippet[:120]}")
        lines.append(f"       Опис: {msg[:180]}")


def summarize_sca(lines: list[str]) -> None:
    sbom = load_json(SCANS_DIR / "sbom.json")
    sca = load_json(SCANS_DIR / "sca_trivy.json")
    lines.append("")
    lines.append("=== 2. SCA та SBOM (Trivy / CycloneDX) ===")
    if sbom:
        lines.append(
            f"SBOM: bomFormat={sbom.get('bomFormat')}, specVersion={sbom.get('specVersion')}, "
            f"components={len(sbom.get('components', []))}, dependencies={len(sbom.get('dependencies', []))}"
        )
    else:
        lines.append("Файл scans/sbom.json відсутній або порожній.")

    if not sca:
        lines.append("Файл scans/sca_trivy.json відсутній або порожній.")
        return

    vulns = []
    for res in sca.get("Results", []):
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            vulns.append((target, v))

    by_sev = Counter(v.get("Severity", "UNKNOWN") for _, v in vulns)
    lines.append(f"Усього вразливостей у залежностях: {len(vulns)} | За рівнем: {dict(by_sev)}")
    for idx, (target, v) in enumerate(vulns, 1):
        vid = v.get("VulnerabilityID", "")
        pkg = v.get("PkgName", "")
        inst = v.get("InstalledVersion", "")
        fixed = v.get("FixedVersion", "-")
        sev = v.get("Severity", "")
        cwe_ids = ", ".join(v.get("CweIDs") or []) or "-"
        cvss_scores = []
        for src, cdata in (v.get("CVSS") or {}).items():
            if "V3Score" in cdata:
                cvss_scores.append(f"{src}:{cdata['V3Score']}")
        cvss_str = ", ".join(cvss_scores) if cvss_scores else "-"
        title = (v.get("Title") or v.get("Description") or "").replace("\n", " ")[:150]
        lines.append(
            f"[D-{idx:02d}] {sev} | {vid} | {pkg} ({inst} -> fix: {fixed}) | "
            f"CVSS: {cvss_str} | CWE: {cwe_ids} | Target: {target}"
        )
        lines.append(f"       Опис: {title}")


def summarize_gitleaks(lines: list[str]) -> None:
    data = load_json(SCANS_DIR / "gitleaks.json")
    lines.append("")
    lines.append("=== 3. Сканування секретів (Gitleaks) ===")
    if data is None:
        lines.append("Файл scans/gitleaks.json відсутній або порожній.")
        return
    if not isinstance(data, list):
        lines.append(f"Неочікуваний формат gitleaks.json: {type(data)}")
        return
    lines.append(f"Усього знахідок секретів: {len(data)}")
    for idx, item in enumerate(data, 1):
        rule = item.get("RuleID", "")
        file_p = item.get("File", "").replace("/src/", "")
        line = item.get("StartLine", 0)
        match = (item.get("Match", "") or "").replace("\n", " ")[:100]
        secret = (item.get("Secret", "") or "")[:60]
        entropy = item.get("Entropy", 0)
        lines.append(
            f"[G-{idx:02d}] {rule} | {file_p}:{line} | Entropy={entropy:.2f} | "
            f"Match={match!r} | Secret={secret!r}"
        )


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    lines: list[str] = []
    summarize_semgrep(lines)
    summarize_sca(lines)
    summarize_gitleaks(lines)
    text = "\n".join(lines) + "\n"
    SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY_PATH.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
