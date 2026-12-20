"""T01 向量结构完整性测试。

pip 中央代理任务单 T01 验收要求：先验证样本结构与期望值完整性，
解析实现分属 T05（Python 侧）与 T06（Go 侧），本项不测解析。
"""

from __future__ import annotations

import json
import pathlib

from src.tests.fixtures.pip_proxy import vectors

DATA_DIR = pathlib.Path(vectors.__file__).parent / "data"
EXPORT_PATH = DATA_DIR / "vectors.json"


def test_name_normalization_vectors_complete() -> None:
    """名称归一化向量覆盖任务单点名的归一化形态。"""
    normalized = {raw: expect for raw, expect in vectors.NAME_NORMALIZATION_VECTORS}
    assert normalized["Foo_Bar.baz"] == "foo-bar-baz"
    assert normalized["flit_core"] == "flit-core"
    # 连续分隔符归一为单个连字符
    assert normalized["Foo__Bar...baz"] == "foo-bar-baz"


def test_sample_projects_structure() -> None:
    """每个项目样本的字段齐全且类型正确。"""
    for sample in vectors.SAMPLE_PROJECTS:
        assert sample["name"] == sample["name"].lower().replace("_", "-").replace(".", "-"), (
            f"样本名 {sample['name']} 必须已是规范形态"
        )
        assert sample["source_url"].endswith(f"/{sample['name']}/")
        assert sample["format"] in {"html", "json"}
        if sample["format"] == "html":
            assert isinstance(sample["body"], str) and "<a " in sample["body"]
        else:
            assert sample["body"] is None
            assert sample["expected"]["api_version"] == "1.0"


def test_sample_expected_files_structure() -> None:
    """期望文件条目的字段齐全、哈希为 64 位十六进制、撤回语义合法。"""
    required_fields = {
        "filename", "url", "hashes", "core_metadata_hash", "metadata_field",
        "requires_python", "yanked", "yanked_reason",
    }
    for sample in vectors.SAMPLE_PROJECTS:
        files = sample["expected"]["files"]
        assert files, f"样本 {sample['name']} 至少一个文件"
        for entry in files:
            assert required_fields <= set(entry), (
                f"{sample['name']}/{entry.get('filename')} 缺字段: "
                f"{required_fields - set(entry)}"
            )
            assert set(entry["hashes"]) == {"sha256"}
            digest = entry["hashes"]["sha256"]
            assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)
            if entry["core_metadata_hash"] is not None:
                assert entry["metadata_field"] is not None
                assert len(entry["core_metadata_hash"]) == 64
            if not entry["yanked"]:
                assert entry["yanked_reason"] is None


def test_percent_encoding_preserved() -> None:
    """%2B 编码在文件名与 URL 中保留，不解码。"""
    demo = next(s for s in vectors.SAMPLE_PROJECTS if s["name"] == "demo-pkg")
    cuda_file = next(
        f for f in demo["expected"]["files"] if "%2B" in f["filename"]
    )
    assert "%2B" in cuda_file["url"]
    assert cuda_file["filename"].endswith(".whl%2Bcu124")


def test_relative_links_resolve_against_source_url() -> None:
    """相对链接依据样本 source_url 解析出期望的绝对地址。"""
    demo = next(s for s in vectors.SAMPLE_PROJECTS if s["name"] == "demo-pkg")
    first = demo["expected"]["files"][0]
    # body 中 href 为 ../../files/af01/...，基于 .../simple/demo-pkg/ 解析
    assert first["url"].startswith("https://proxy.example/pip/files/af01/")
    sparse = next(s for s in vectors.SAMPLE_PROJECTS if s["name"] == "demo-sparse")
    # ../files/af04 相对 .../simple/demo-sparse/ 按 RFC 3986 上一层
    assert sparse["expected"]["files"][0]["url"].endswith("/simple/files/af04/demo_sparse-0.0.1.tar.gz")


def test_json_body_generated_from_expectation() -> None:
    """JSON 样本正文由期望反向生成且可解析回期望的文件集合。"""
    demo_alt = next(s for s in vectors.SAMPLE_PROJECTS if s["name"] == "demo-alt")
    body = vectors.to_json_body(demo_alt)
    payload = json.loads(body)
    assert payload["meta"]["api-version"] == "1.0"
    assert payload["name"] == "demo-alt"
    assert len(payload["files"]) == 1
    entry = payload["files"][0]
    assert entry["url"].startswith("https://files.example/")
    assert entry["requires-python"] == ">=3.9,<4"
    assert entry["yanked"] is True  # 撤回无理由：布尔形态，非对象


def test_error_samples_reject_parsing() -> None:
    """错误样本全部要求不可解析为项目页（含 404 与不兼容主版本）。"""
    assert vectors.ERROR_SAMPLES
    for sample in vectors.ERROR_SAMPLES:
        assert sample["expect_parsed_as_project"] is False
        assert sample["http_status"] >= 400 or sample["name"] in {
            "login_page_html", "incompatible_major_version",
        }


def test_exported_json_copy_matches_vectors() -> None:
    """导出的 data/vectors.json 与向量定义一致（Go 侧消费同一副本）。"""
    assert EXPORT_PATH.exists(), (
        f"缺少导出副本 {EXPORT_PATH}；请运行导出脚本生成"
    )
    exported = json.loads(EXPORT_PATH.read_text(encoding="utf-8"))
    assert exported["name_normalization"] == [
        {"input": raw, "expected": expect}
        for raw, expect in vectors.NAME_NORMALIZATION_VECTORS
    ]
    exported_projects = {p["name"]: p for p in exported["projects"]}
    assert set(exported_projects) == {s["name"] for s in vectors.SAMPLE_PROJECTS}
    for sample in vectors.SAMPLE_PROJECTS:
        copy_ = exported_projects[sample["name"]]
        assert copy_["source_url"] == sample["source_url"]
        assert copy_["format"] == sample["format"]
        assert copy_["files"] == [
            {k: v for k, v in f.items()} for f in sample["expected"]["files"]
        ]
    assert exported["root_page_projects"] == list(vectors.ROOT_PAGE_PROJECTS)
    assert exported["error_samples"] == [
        {
            "name": s["name"],
            "http_status": s["http_status"],
            "content_type": s["content_type"],
            "body": s["body"],
            "expect_parsed_as_project": s["expect_parsed_as_project"],
        }
        for s in vectors.ERROR_SAMPLES
    ]
