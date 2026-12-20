"""pip 中央代理 T01 协议向量：PyPA Simple Repository API 样本与期望结果。

任务单 ``docs/pip-proxy-development-plan.md`` T01：建立脱敏、最小化的自制
HTML/JSON 样本与期望结果。主仓本文件为向量唯一事实来源；Go 网关侧
（``gateway/internal/pipproxy``）以逐字节一致的 JSON 副本消费同一向量，
由两侧测试共同保证跨语言一致性。

样本全部为手工构造的中性内容，不含任何真实上游索引数据：
- 名称归一化：``Foo_Bar.baz`` 规范化为 ``foo-bar-baz``（PEP 503）；
- ``%2B`` 编码保留（CUDA 本地版本如 ``cp311%2Bcu124`` 形态）；
- 相对链接依据最终响应 URL 解析；
- 跨域文件链接（索引域与文件域分离）；
- 撤回文件带理由（PEP 592）；
- PEP 658 / PEP 714 新旧元数据字段并存；
- 404 与上游错误页（不可伪装成缺包）。
"""

from __future__ import annotations

import json
from typing import Any, Final

# ---------------------------------------------------------------------------
# 名称归一化（PEP 503）：小写，连续点/下划线/连字符归一为单个连字符
# ---------------------------------------------------------------------------

NAME_NORMALIZATION_VECTORS: Final[tuple[tuple[str, str], ...]] = (
    ("Foo_Bar.baz", "foo-bar-baz"),
    ("Foo__Bar...baz", "foo-bar-baz"),
    ("A", "a"),
    ("already-normal", "already-normal"),
    ("flit_core", "flit-core"),
    ("Foo...Bar___Baz-qux", "foo-bar-baz-qux"),
)

# ---------------------------------------------------------------------------
# 项目页样本
# ---------------------------------------------------------------------------
# 每个样本是一个自包含的最小 Simple API 项目页，配期望解析结果。
# ``source_url`` 是样本宣称的最终响应 URL，相对链接依据它解析。
# 期望条目字段：
#   filename            原始文件名（保留 %2B 等编码时不解码）
#   url                 解析出的绝对下载 URL
#   hashes              {算法: 十六进制摘要}
#   core_metadata_hash  PEP 658/714 元数据摘要（无声明时为 None）
#   metadata_field      元数据声明字段名（HTML: data-core-metadata /
#                       data-dist-info-metadata；JSON: core-metadata /
#                       dist-info-metadata；无声明为 None）
#   requires_python     Requires-Python（无声明为 None）
#   yanked / yanked_reason  PEP 592 撤回状态与理由

SAMPLE_PROJECTS: Final[tuple[dict[str, Any], ...]] = (
    {
        # HTML 项目页：相对链接 + PEP 658/714 双字段 + 撤回带理由
        "name": "demo-pkg",
        "source_url": "https://proxy.example/pip/simple/demo-pkg/",
        "format": "html",
        "body": (
            "<!DOCTYPE html>\n"
            "<html>\n"
            "  <head><title>Links for demo-pkg</title></head>\n"
            "  <body>\n"
            "  <h1>Links for demo-pkg</h1>\n"
            "  <a href=\"../../files/af01/demo_pkg-1.0-py3-none-any.whl#sha256="
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""
            " data-core-metadata=\"sha256="
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\">"
            "demo_pkg-1.0-py3-none-any.whl</a><br/>\n"
            "  <a href=\"../../files/af02/"
            "demo_pkg-2.0-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl%2Bcu124"
            "#sha256=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\""
            " data-dist-info-metadata=\"sha256="
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\">"
            "demo_pkg-2.0-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl%2Bcu124</a><br/>\n"
            "  <a href=\"../../files/af03/demo_pkg-1.5.tar.gz#sha256="
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\""
            " data-yanked=\"superseded by 2.0\">demo_pkg-1.5.tar.gz</a><br/>\n"
            "  </body>\n"
            "</html>\n"
        ),
        "expected": {
            "files": (
                {
                    "filename": "demo_pkg-1.0-py3-none-any.whl",
                    "url": "https://proxy.example/pip/files/af01/demo_pkg-1.0-py3-none-any.whl",
                    "hashes": {"sha256": "a" * 64},
                    "core_metadata_hash": "b" * 64,
                    "metadata_field": "data-core-metadata",
                    "requires_python": None,
                    "yanked": False,
                    "yanked_reason": None,
                },
                {
                    # 文件名含 %2B 编码，解析时保留原始编码不解码
                    "filename": (
                        "demo_pkg-2.0-cp311-cp311-manylinux_2_17_x86_64."
                        "manylinux2014_x86_64.whl%2Bcu124"
                    ),
                    "url": (
                        "https://proxy.example/pip/files/af02/demo_pkg-2.0-cp311-cp311-"
                        "manylinux_2_17_x86_64.manylinux2014_x86_64.whl%2Bcu124"
                    ),
                    "hashes": {"sha256": "c" * 64},
                    "core_metadata_hash": "d" * 64,
                    "metadata_field": "data-dist-info-metadata",
                    "requires_python": None,
                    "yanked": False,
                    "yanked_reason": None,
                },
                {
                    "filename": "demo_pkg-1.5.tar.gz",
                    "url": "https://proxy.example/pip/files/af03/demo_pkg-1.5.tar.gz",
                    "hashes": {"sha256": "e" * 64},
                    "core_metadata_hash": None,
                    "metadata_field": None,
                    "requires_python": None,
                    "yanked": True,
                    "yanked_reason": "superseded by 2.0",
                },
            ),
        },
    },
    {
        # JSON 项目页：绝对跨域链接 + requires-python + 撤回无理由
        "name": "demo-alt",
        "source_url": "https://proxy.example/pip/simple/demo-alt/",
        "format": "json",
        "body": None,  # 由 to_json_body 依据期望反向生成
        "expected": {
            "api_version": "1.0",
            "files": (
                {
                    "filename": "demo_alt-0.1-py3-none-any.whl",
                    "url": "https://files.example/direct/demo_alt-0.1-py3-none-any.whl",
                    "hashes": {"sha256": "f" * 64},
                    "core_metadata_hash": None,
                    "metadata_field": "core-metadata",
                    "requires_python": ">=3.9,<4",
                    "yanked": True,
                    "yanked_reason": None,
                },
            ),
        },
    },
    {
        # HTML 稀疏样本：仅 sdist、无任何可选声明
        "name": "demo-sparse",
        "source_url": "https://proxy.example/pip/simple/demo-sparse/",
        "format": "html",
        "body": (
            "<!DOCTYPE html>\n"
            "<html><body>\n"
            "<a href=\"../files/af04/demo_sparse-0.0.1.tar.gz#sha256="
            "0000000000000000000000000000000000000000000000000000000000000123\">"
            "demo_sparse-0.0.1.tar.gz</a><br/>\n"
            "</body></html>\n"
        ),
        "expected": {
            "files": (
                {
                    "filename": "demo_sparse-0.0.1.tar.gz",
                    "url": "https://proxy.example/pip/simple/files/af04/demo_sparse-0.0.1.tar.gz",
                    "hashes": {"sha256": "0" * 61 + "123"},
                    "core_metadata_hash": None,
                    "metadata_field": None,
                    "requires_python": None,
                    "yanked": False,
                    "yanked_reason": None,
                },
            ),
        },
    },
)

# ---------------------------------------------------------------------------
# 根页样本（按授权范围过滤后的已授权项目列表）
# ---------------------------------------------------------------------------

ROOT_PAGE_PROJECTS: Final[tuple[str, ...]] = (
    "demo-alt",
    "demo-pkg",
    "demo-sparse",
)

# ---------------------------------------------------------------------------
# 错误页样本：404 不可伪装成缺包；错误 HTML / 登录页不可入库
# ---------------------------------------------------------------------------

ERROR_SAMPLES: Final[tuple[dict[str, Any], ...]] = (
    {
        "name": "upstream_error_html",
        "http_status": 502,
        "content_type": "text/html",
        "body": (
            "<html><head><title>502 Bad Gateway</title></head>"
            "<body><h1>502 Bad Gateway</h1><p>upstream temporarily unavailable</p></body></html>"
        ),
        "expect_parsed_as_project": False,
    },
    {
        "name": "login_page_html",
        "http_status": 200,
        "content_type": "text/html",
        "body": (
            "<html><head><title>Sign in</title></head>"
            "<body><h1>Sign in</h1><form action=\"/login\"><input name=\"password\"/></form></body></html>"
        ),
        "expect_parsed_as_project": False,
    },
    {
        "name": "unknown_project_404",
        "http_status": 404,
        "content_type": "text/plain",
        "body": "not found",
        "expect_parsed_as_project": False,
    },
    {
        "name": "incompatible_major_version",
        "http_status": 200,
        "content_type": "application/vnd.pypi.simple.v2+json",
        "body": '{"meta":{"api-version":"2.0"},"name":"demo-alt","projects":[],"files":[]}',
        "expect_parsed_as_project": False,
    },
)


def to_json_body(sample: dict[str, Any]) -> str:
    """按样本期望生成对应的 Simple JSON v1 项目页正文。

    JSON 样本不手写正文，由期望结果反向生成，保证样本与期望天然一致；
    ``core_metadata_hash`` 为 None 时对应文件不携带元数据字段，
    ``metadata_field`` 记录的是「若存在则会使用的声明字段名」。
    """
    files_payload: list[dict[str, Any]] = []
    for expected_file in sample["expected"]["files"]:
        file_entry: dict[str, Any] = {
            "filename": expected_file["filename"],
            "url": expected_file["url"],
            "hashes": expected_file["hashes"],
        }
        if expected_file["core_metadata_hash"] is not None:
            file_entry[expected_file["metadata_field"]] = (
                f"sha256={expected_file['core_metadata_hash']}"
            )
        if expected_file["requires_python"] is not None:
            file_entry["requires-python"] = expected_file["requires_python"]
        if expected_file["yanked"]:
            if expected_file["yanked_reason"] is not None:
                file_entry["yanked"] = {"reason": expected_file["yanked_reason"]}
            else:
                file_entry["yanked"] = True
        files_payload.append(file_entry)
    payload = {
        "meta": {"api-version": sample["expected"]["api_version"]},
        "name": sample["name"],
        "files": files_payload,
    }
    return json.dumps(payload, indent=2)
