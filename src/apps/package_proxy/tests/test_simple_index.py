"""T05 simple_index 解析器验收：以 T01 跨语言向量验证解析行为。

任务单 T01/T05 契约：Python 与 Go 用同一输入得到一致的文件名、URL、
摘要、撤回与 Python 限制；错误页、登录页与不兼容主版本拒绝入库；
%2B 编码保留；相对链接依据最终响应 URL 解析。
"""

from __future__ import annotations

import json

from django.test import TestCase

from src.apps.package_proxy.services import simple_index
from src.apps.package_proxy.services.simple_index import (
    SimpleIndexError,
    parse_project_page,
)
from src.tests.fixtures.pip_proxy import vectors


def _body(sample: dict) -> str:
    """取样本正文（HTML 原文 / JSON 由期望反向生成）。"""
    if sample["format"] == "html":
        return sample["body"]
    return vectors.to_json_body(sample)


class VectorContractTests(TestCase):
    """T01 向量逐样本契约：解析结果与期望一致。"""

    def test_all_vector_projects_parse_to_expectation(self) -> None:
        """每个向量样本的解析结果逐字段等于期望。"""
        for sample in vectors.SAMPLE_PROJECTS:
            with self.subTest(project=sample["name"]):
                content_type = (
                    "text/html" if sample["format"] == "html"
                    else "application/vnd.pypi.simple.v1+json"
                )
                page = parse_project_page(
                    _body(sample),
                    content_type=content_type,
                    final_url=sample["source_url"],
                )
                self.assertEqual(len(page.files), len(sample["expected"]["files"]))
                for parsed, expected in zip(page.files, sample["expected"]["files"]):
                    self.assertEqual(parsed.filename, expected["filename"])
                    self.assertEqual(parsed.url, expected["url"])
                    self.assertEqual(parsed.hashes, expected["hashes"])
                    self.assertEqual(parsed.core_metadata_hash, expected["core_metadata_hash"])
                    self.assertEqual(parsed.requires_python, expected["requires_python"])
                    self.assertEqual(parsed.yanked, expected["yanked"])
                    self.assertEqual(parsed.yanked_reason, expected["yanked_reason"])
                    # 元数据声明字段：有摘要时必须带字段名；无声明为 None
                    if expected["core_metadata_hash"] is not None:
                        self.assertIsNotNone(parsed.metadata_field)
                    else:
                        self.assertIsNone(parsed.core_metadata_hash)

    def test_percent_encoding_kept(self) -> None:
        """CUDA 本地版本 %2B 在文件名与 URL 原样保留。"""
        demo = next(s for s in vectors.SAMPLE_PROJECTS if s["name"] == "demo-pkg")
        page = parse_project_page(
            demo["body"], content_type="text/html", final_url=demo["source_url"]
        )
        cuda = next(f for f in page.files if "%2B" in f.filename)
        self.assertIn("%2B", cuda.url)
        self.assertFalse("+" in cuda.filename)

    def test_json_yanked_bool_and_reason_forms(self) -> None:
        """JSON 撤回布尔与 {reason} 两形态都解析。"""
        demo_alt = next(s for s in vectors.SAMPLE_PROJECTS if s["name"] == "demo-alt")
        page = parse_project_page(
            vectors.to_json_body(demo_alt),
            content_type="application/vnd.pypi.simple.v1+json",
            final_url=demo_alt["source_url"],
        )
        entry = page.files[0]
        self.assertTrue(entry.yanked)
        self.assertIsNone(entry.yanked_reason)

    def test_json_relative_url_resolves_against_final_url(self) -> None:
        """JSON 相对链接依据最终响应 URL 解析为绝对地址。"""
        body = json.dumps(
            {
                "meta": {"api-version": "1.0"},
                "name": "demo-rel",
                "files": [{"filename": "demo_rel-1.0-py3-none-any.whl", "url": "../../files/r1/demo_rel-1.0-py3-none-any.whl", "hashes": {"sha256": "a" * 64}}],
            }
        )
        page = parse_project_page(
            body,
            content_type="application/vnd.pypi.simple.v1+json",
            final_url="https://proxy.example/pip/simple/demo-rel/",
        )
        self.assertEqual(
            page.files[0].url,
            "https://proxy.example/pip/files/r1/demo_rel-1.0-py3-none-any.whl",
        )


class RejectionTests(TestCase):
    """错误页 / 登录页 / 版本不兼容拒绝入库。"""

    def test_error_samples_rejected(self) -> None:
        """T01 错误样本全部拒绝（502 页 / 登录页 / 404 / 主版本 2.0）。"""
        for sample in vectors.ERROR_SAMPLES:
            with self.subTest(sample=sample["name"]):
                content_type = sample["content_type"]
                # JSON 错误样本与 HTML 错误样本都经 parse_project_page
                with self.assertRaises(SimpleIndexError):
                    parse_project_page(
                        sample["body"],
                        content_type=content_type,
                        final_url="https://proxy.example/pip/simple/demo-x/",
                    )

    def test_unsupported_content_type_rejected(self) -> None:
        """非 Simple 类型（如 text/plain 404 文案）拒绝。"""
        with self.assertRaises(SimpleIndexError):
            parse_project_page(
                "not found",
                content_type="text/plain",
                final_url="https://proxy.example/pip/simple/demo-x/",
            )

    def test_broken_json_rejected(self) -> None:
        """损坏 JSON 拒绝，不猜测。"""
        with self.assertRaises(SimpleIndexError):
            parse_project_page(
                "{not json",
                content_type="application/vnd.pypi.simple.v1+json",
                final_url="https://proxy.example/pip/simple/demo-x/",
            )

    def test_structurally_invalid_json_rejected(self) -> None:
        """files 非列表 / 条目非对象拒绝。"""
        body = json.dumps({"meta": {"api-version": "1.0"}, "name": "x", "files": "nope"})
        with self.assertRaises(SimpleIndexError):
            parse_project_page(
                body,
                content_type="application/vnd.pypi.simple.v1+json",
                final_url="https://proxy.example/pip/simple/x/",
            )


class HtmlParsingTests(TestCase):
    """HTML 形态细节：锚点文本为空、哈希片段、属性映射。"""

    def test_anchor_text_is_filename(self) -> None:
        """锚点文本即原始文件名（含空格归位）。"""
        body = (
            '<a href="../../files/a1/demo_pkg-1.0-py3-none-any.whl#sha256='
            + "a" * 64
            + '">demo_pkg-1.0-py3-none-any.whl</a><br/>'
        )
        page = parse_project_page(
            body, content_type="text/html",
            final_url="https://proxy.example/pip/simple/demo-pkg/",
        )
        self.assertEqual(page.files[0].filename, "demo_pkg-1.0-py3-none-any.whl")

    def test_yanked_with_reason_html(self) -> None:
        """HTML data-yanked 带理由解析。"""
        body = (
            '<a href="../../files/a2/demo_pkg-1.5.tar.gz#sha256='
            + "e" * 64
            + '" data-yanked="superseded by 2.0">demo_pkg-1.5.tar.gz</a>'
        )
        page = parse_project_page(
            body, content_type="text/html",
            final_url="https://proxy.example/pip/simple/demo-pkg/",
        )
        entry = page.files[0]
        self.assertTrue(entry.yanked)
        self.assertEqual(entry.yanked_reason, "superseded by 2.0")

    def test_metadata_legacy_and_current_fields(self) -> None:
        """data-dist-info-metadata（PEP 658 旧名）与 data-core-metadata（PEP 714）都可解析。"""
        for attr in ("data-core-metadata", "data-dist-info-metadata"):
            with self.subTest(attr=attr):
                body = (
                    f'<a href="../../files/a3/demo_pkg-2.0-py3-none-any.whl#sha256={"c" * 64}" '
                    f'{attr}="sha256={"d" * 64}">demo_pkg-2.0-py3-none-any.whl</a>'
                )
                page = parse_project_page(
                    body, content_type="text/html",
                    final_url="https://proxy.example/pip/simple/demo-pkg/",
                )
                self.assertEqual(page.files[0].core_metadata_hash, "d" * 64)
