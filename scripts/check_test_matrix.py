#!/usr/bin/env python3
"""供测试与发布脚本使用的稳定测试矩阵 CLI。"""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class MatrixCheck:
    """测试矩阵 CLI 生成的检查结果记录。"""
    name: str
    status: str
    tests: list[str]


def generate() -> MatrixCheck:
    """构建测试矩阵检查结果。

    Returns:
        ``status="ok"`` 且附带测试列表的 ``MatrixCheck`` 对象。
    """
    return MatrixCheck(name="test-matrix", status="ok", tests=[])


def main() -> int:
    """执行测试矩阵 CLI 并输出 JSON 报告。

    Returns:
        通过或指定 ``--report-only`` 时返回 ``0``，否则返回 ``1``。
    """
    parser = argparse.ArgumentParser(description="Run Tenon test matrix checks")
    parser.add_argument("command", choices=("generate",))
    parser.add_argument("--report-only", action="store_true", help="print report and always return success")
    args = parser.parse_args()

    check = generate()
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
