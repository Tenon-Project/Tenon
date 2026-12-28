#!/usr/bin/env python3
"""拒绝为空、含跳过或含失败用例的必跑实环境回归报告。"""
from __future__ import annotations
import argparse
from pathlib import Path
import xml.etree.ElementTree as ET


def verify(path: Path) -> int:
    """校验 JUnit XML 报告仅包含已通过的测试用例。

    Args:
        path: JUnit XML 报告文件路径。

    Returns:
        已通过的 ``testcase`` 数量。

    Raises:
        ValueError: 报告为空或包含 failure、error、skipped 用例时抛出。
    """
    cases = list(ET.parse(path).iter("testcase"))
    if not cases:
        raise ValueError("No actual regression cases")
    rejected = [case.attrib.get("name", "(unnamed)") for case in cases
                if any(case.find(tag) is not None for tag in ("failure", "error", "skipped"))]
    if rejected:
        raise ValueError("Mandatory live regression was not executed successfully: " + ", ".join(rejected))
    return len(cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    print(f"Mandatory live regression: {verify(args.report)} passed")
