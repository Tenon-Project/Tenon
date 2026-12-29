"""索引刷新聚合行为测试（混合源组多镜像文件并集）。

覆盖：组内多镜像各自只收录一部分包时（CUDA 组常见形态：pypi 无
+cu128 变体、pytorch 通道无纯 PyPI 依赖），项目页必须聚合全部可用
镜像的文件并集，不得因单镜像视角把快照文件集收窄。
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest import mock

from src.apps.package_proxy.models import Mirror, SourceGroup
from src.apps.package_proxy.services import catalog, index_refresh, upstream
from src.tests.base import BaseTestCase


def _page(files: list[str], index_url: str) -> object:
    """构造带文件名列表的项目页替身。"""
    entries = [
        SimpleNamespace(
            filename=filename, url=f"{index_url}/{filename}",
            hashes={"sha256": "a" * 64}, requires_python=">=3.10",
            yanked=False, yanked_reason="",
        )
        for filename in files
    ]
    return SimpleNamespace(files=entries)


class IndexRefreshMergeTests(BaseTestCase):
    """refresh 对混合源组的聚合语义。"""

    def setUp(self) -> None:
        """初始化双镜像混合源组。"""
        super().setUp()
        self.group = SourceGroup.objects.create(
            group_id="merge-g1", name="混合源组", enabled=True,
            index_hosts=["https://pypi.example", "https://pytorch.example"],
            file_hosts=["https://pypi.example", "https://pytorch.example"],
        )
        self.pypi = Mirror.objects.create(
            group=self.group, index_url="https://pypi.example/simple",
            enabled=True, health_status="healthy", latency_ms=100,
        )
        self.cuda = Mirror.objects.create(
            group=self.group, index_url="https://pytorch.example/whl/cu128",
            enabled=True, health_status="healthy", latency_ms=200,
        )
        self.snapshot = catalog.ensure_snapshot(self.group, "torch")

    def test_merges_files_across_group_mirrors(self) -> None:
        """pypi 页与 pytorch 页的文件必须并集出现在返回列表。"""

        pypi_files = ["torch-2.6.0-cp311-cp311-manylinux_2_28_x86_64.whl"]
        cuda_files = ["torch-2.11.0+cu128-cp311-cp311-manylinux_2_28_x86_64.whl"]

        def fake_fetch(mirror, canonical_name, *, client=None):
            """按镜像返回对应文件列表：CUDA 镜像回 cu128 变体，其余回 pypi 文件。"""
            files = cuda_files if mirror.pk == self.cuda.pk else pypi_files
            return SimpleNamespace(page=_page(files, mirror.index_url), elapsed_seconds=0.1,
                                   final_url=mirror.index_url, entries=())

        with mock.patch.object(upstream, "fetch_project_page", side_effect=fake_fetch):
            count = index_refresh.refresh(str(self.snapshot.pk), self.group.policy_revision)
        result = index_refresh.lookup(self.snapshot, self.group.policy_revision)

        names = {item["filename"] for item in result.get("files", ())} if "files" in result else set()
        self.assertEqual(count, {"count": 2})
        stored = dict(self.snapshot.artifacts.values_list("original_filename", "source_mirror_id"))
        self.assertEqual(stored[pypi_files[0]], self.pypi.pk)
        self.assertEqual(stored[cuda_files[0]], self.cuda.pk)
        self.assertIn("torch-2.11.0+cu128-cp311-cp311-manylinux_2_28_x86_64.whl", names)
        self.assertIn("torch-2.6.0-cp311-cp311-manylinux_2_28_x86_64.whl", names)
        self.assertTrue({"torch-2.11.0+cu128-cp311-cp311-manylinux_2_28_x86_64.whl",
                         "torch-2.6.0-cp311-cp311-manylinux_2_28_x86_64.whl"} <= stored.keys())

    def test_mirror_missing_package_does_not_narrow_snapshot(self) -> None:
        """某镜像 404/403 不得覆盖快照：其余镜像文件保持可见。"""

        cuda_files = ["torch-2.11.0+cu128-cp311-cp311-manylinux_2_28_x86_64.whl"]

        def fake_fetch(mirror, canonical_name, *, client=None):
            """CUDA 镜像正常返回文件，pypi 镜像抛缺包。"""
            if mirror.pk == self.cuda.pk:
                return SimpleNamespace(page=_page(cuda_files, mirror.index_url), elapsed_seconds=0.1,
                                       final_url=mirror.index_url, entries=())
            raise upstream.PackageNotFound("missing")

        with mock.patch.object(upstream, "fetch_project_page", side_effect=fake_fetch):
            count = index_refresh.refresh(str(self.snapshot.pk), self.group.policy_revision)
        result = index_refresh.lookup(self.snapshot, self.group.policy_revision)

        names = {item["filename"] for item in result.get("files", ())} if "files" in result else set()
        self.assertIn("torch-2.11.0+cu128-cp311-cp311-manylinux_2_28_x86_64.whl", names)

    def test_all_mirrors_missing_reports_missing(self) -> None:
        """组内全部镜像均缺包时按 missing 处理（不误报 offline）。"""

        def fake_fetch(mirror, canonical_name, *, client=None):
            """全部镜像一律抛缺包。"""
            raise upstream.PackageNotFound("missing")

        with mock.patch.object(upstream, "fetch_project_page", side_effect=fake_fetch):
            count = index_refresh.refresh(str(self.snapshot.pk), self.group.policy_revision)
        result = index_refresh.lookup(self.snapshot, self.group.policy_revision)

        self.assertEqual(count, {"count": 0})
        self.assertEqual(result, {"missing": True})
        self.assertEqual(self.group.mirrors.filter(health_status="healthy").count(), 2)

    def test_all_mirrors_unavailable_is_offline_not_missing(self) -> None:
        """全部镜像不可用时判 offline 而非 missing。"""
        def fake_fetch(mirror, canonical_name, *, client=None):
            """pypi 镜像缺包、CUDA 镜像不可用，综合判定为 offline。"""
            if mirror.pk == self.pypi.pk:
                raise upstream.PackageNotFound("missing")
            raise upstream.UpstreamError("offline")

        with mock.patch.object(upstream, "fetch_project_page", side_effect=fake_fetch):
            self.assertEqual(index_refresh.refresh(str(self.snapshot.pk), self.group.policy_revision), {"count": 0})
        self.assertEqual(index_refresh.lookup(self.snapshot, self.group.policy_revision), {"offline": True})
        self.pypi.refresh_from_db()
        self.cuda.refresh_from_db()
        self.assertEqual(self.pypi.health_status, "healthy")
        self.assertEqual(self.cuda.health_status, "down")

    def test_primary_failure_still_yields_secondary_files_and_source(self) -> None:
        """主镜像失效时仍产出备用镜像文件与来源。"""
        filename = "torch-2.11.0+cu128-cp311-cp311-manylinux_2_28_x86_64.whl"

        def fake_fetch(mirror, canonical_name, *, client=None):
            """主镜像不可用，备用镜像正常返回文件。"""
            if mirror.pk == self.pypi.pk:
                raise upstream.UpstreamError("offline")
            return SimpleNamespace(page=_page([filename], mirror.index_url), elapsed_seconds=0.1,
                                   final_url=mirror.index_url, entries=())

        with mock.patch.object(upstream, "fetch_project_page", side_effect=fake_fetch):
            self.assertEqual(index_refresh.refresh(str(self.snapshot.pk), self.group.policy_revision), {"count": 1})
        self.assertEqual([entry["filename"] for entry in index_refresh.lookup(self.snapshot, self.group.policy_revision)["files"]], [filename])
        artifact = self.snapshot.artifacts.get(original_filename=filename)
        self.assertEqual(artifact.source_mirror_id, self.cuda.pk)
        self.assertTrue(artifact.source_url.startswith(self.cuda.index_url + "/"))
