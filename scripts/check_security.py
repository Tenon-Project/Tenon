#!/usr/bin/env python3
"""Stable security-check CLI used by tests and release scripts."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
SECURITY_CASES_PATH = ROOT / "src" / "tests" / "security" / "security_cases.yml"
COMPANION_SECURITY_CASES_PATH = ROOT / "node" / "tests" / "security" / "security_cases.yml"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.generate_security_matrix import security_matrix


@dataclass(frozen=True)
class SecurityCheck:
    name: str
    status: str
    findings: list[str]
    metadata: dict | None = None


def _security_case_paths() -> tuple[Path, ...]:
    """返回宿主与各插件声明的安全案例文件（支持任意嵌套的 tests/ 目录）。"""
    builtin_root = ROOT / 'src/plugins'
    external_root = ROOT / 'plugins'
    plugin_paths = tuple(sorted(
        [*builtin_root.glob('*/tests/**/security/security_cases.yml'),
         *builtin_root.glob('*/*/tests/**/security/security_cases.yml'),
         *external_root.glob('*/tests/**/security/security_cases.yml')]
    ))
    paths = [SECURITY_CASES_PATH, *plugin_paths]
    if COMPANION_SECURITY_CASES_PATH.is_file():
        paths.append(COMPANION_SECURITY_CASES_PATH)
    return tuple(paths)


def _display_case_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _security_case_mappings(paths: tuple[Path, ...]) -> list[dict[str, object]]:
    """读取并合并所有安全案例映射。"""
    mappings: list[dict[str, object]] = []
    for path in paths:
        if not path.is_file():
            continue
        cases = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(cases, dict):
            raise ValueError(f'安全案例文件必须是对象: {path}')
        raw_mappings = cases.get("mappings") or []
        if not isinstance(raw_mappings, list):
            raise ValueError(f'安全案例 mappings 必须是列表: {path}')
        mappings.extend(item for item in raw_mappings if isinstance(item, dict))
    return mappings


def generate_matrix() -> SecurityCheck:
    required_refs = {str(item["id"]) for item in security_matrix()}
    case_paths = _security_case_paths()
    mappings = _security_case_mappings(case_paths)
    covered_refs: set[str] = set()
    for mapping in mappings:
        if not isinstance(mapping, dict):
            continue
        for ref in mapping.get("matrix_refs") or []:
            covered_refs.add(str(ref))

    missing = sorted(required_refs - covered_refs)
    unknown = sorted(covered_refs - required_refs)
    findings = [f"missing matrix_refs coverage: {ref}" for ref in missing]
    findings.extend(f"unknown matrix_refs entry: {ref}" for ref in unknown)
    return SecurityCheck(
        name="security-matrix",
        status="ok" if not findings else "fail",
        findings=findings,
        metadata={
            "matrix_count": len(required_refs),
            "covered_count": len(required_refs - set(missing)),
            "cases_paths": [_display_case_path(path) for path in case_paths if path.is_file()],
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Tenon security checks")
    parser.add_argument("command", choices=("generate-matrix",))
    parser.add_argument("--report-only", action="store_true", help="print report and always return success")
    args = parser.parse_args()

    check = generate_matrix()
    report = {
        "status": check.status,
        "checks": [asdict(check)],
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.report_only:
        return 0
    return 0 if report["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
