"""预热索引与在线索引共享同一源组候选集。"""
from hashlib import sha256
from html.parser import HTMLParser
from unittest.mock import Mock, patch
from urllib.parse import urljoin
from urllib.request import urlopen

from django.test import TransactionTestCase

from src.apps.package_proxy.models import Artifact, Mirror, PreheatJob, SourceGroup
from src.apps.package_proxy.services import catalog, index_refresh, preheats, simple_index, upstream
from src.apps.package_proxy.services.preheat_index import local_index


class _Links(HTMLParser):
    """从 HTML 文本提取超链接 href 的解析器。"""

    def __init__(self, text):
        """用给定 HTML 文本初始化并立即解析。"""
        super().__init__()
        self.links = []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        """收集 a 标签的 href。"""
        if tag == "a":
            self.links.append(dict(attrs)["href"])


class MixedPreheatIndexTests(TransactionTestCase):
    """混合源组预热索引聚合行为。"""

    def test_http_preheat_merges_cuda_and_public_dependencies_without_cross_group(self):
        """通过 HTTP 预热合并 CUDA 与公共依赖，且不跨源组。"""
        group = SourceGroup.objects.create(group_id="mixed-preheat", name="mixed")
        pypi = Mirror.objects.create(group=group, index_url="https://pypi.example/simple",
                                     enabled=True, health_status="healthy", latency_ms=5)
        cuda = Mirror.objects.create(group=group, index_url="https://pytorch.example/whl/cu126",
                                     enabled=True, health_status="healthy", latency_ms=15)
        foreign = Mirror.objects.create(group=SourceGroup.objects.create(group_id="foreign", name="foreign"),
                                        index_url="https://foreign.example/simple")
        job = PreheatJob.objects.create(group=group, requested_by="42", idempotency_key="mixed-preheat",
                                        requirements_text="torch==2.14.1+cu126\nnumpy==2.0\n")
        preheats.begin_attempt(job, stage=PreheatJob.STATUS_RESOLVING)

        cpu_name = "torch-2.14.1-cp312-cp312-manylinux_2_28_x86_64.whl"
        cuda_name = "torch-2.14.1+cu126-cp312-cp312-manylinux_2_28_x86_64.whl"
        numpy_name = "numpy-2.0-cp312-cp312-manylinux_2_28_x86_64.whl"
        cpu_hash, cuda_hash, numpy_hash = (sha256(x).hexdigest() for x in (b"cpu", b"cuda", b"numpy"))
        seen = []
        downloaded = []

        def page(mirror, name):
            """桩函数：按镜像返回预置的包索引页，模拟跨镜像查询差异。"""
            seen.append((mirror.pk, name))
            assert mirror.pk != foreign.pk
            if mirror.pk == cuda.pk and name == "numpy":
                raise upstream.PackageNotFound("no numpy")
            if name == "torch" and mirror.pk == pypi.pk:
                entries = [(cpu_name, cpu_hash)]
            elif name == "torch":
                # 同名但摘要不同不得替换首个排名身份；独立的 CUDA 变体保留。
                entries = [(cpu_name, "f" * 64), (cuda_name, cuda_hash)]
            else:
                entries = [(numpy_name, numpy_hash)]
            body = "".join(f'<a href="{mirror.index_url}/{filename}#sha256={digest}">{filename}</a>'
                           for filename, digest in entries)
            parsed = simple_index.parse_project_page(body, content_type="text/html",
                                                     final_url=mirror.index_url + "/" + name + "/")
            return upstream.FetchResult(parsed, 0.025, mirror.index_url, parsed.files)

        def fetch(artifact, *args):
            """桩函数：模拟下载领取并发布产物，记录下载来源。"""
            downloaded.append((artifact.original_filename, artifact.source_mirror_id, artifact.sha256))
            claim = catalog.claim_download(artifact, holder="fixture")
            assert claim is not None
            assert catalog.publish_artifact(
                claim.artifact, generation=claim.generation, object_key="fixture/cuda",
                sha256=cuda_hash, size_bytes=4,
            )
            artifact.refresh_from_db()
            return artifact

        s3 = Mock()
        response = s3.get_object.return_value
        response.stream.return_value = (b"cuda",)

        with (patch.object(upstream, "fetch_project_page", side_effect=page),
              patch("src.apps.package_proxy.services.preheat_index.fetch_or_join", side_effect=fetch),
              patch("src.apps.package_proxy.services.preheat_index.get_s3_client", return_value=s3),
              patch("src.apps.package_proxy.services.preheat_index.get_s3_bucket", return_value="fixture")):
            with local_index(job, pypi) as (index, _):
                with urlopen(index + "torch/", timeout=5) as reply:
                    links = _Links(reply.read().decode()).links
                self.assertEqual(len(links), 2)
                # urllib 会编码 '+'，摘要用于标识路由，不依赖该表示。
                cpu_link = next(link for link in links if cpu_hash in link)
                cuda_link = next(link for link in links if cuda_hash in link)
                self.assertIn(cpu_name, cpu_link)
                self.assertNotIn("f" * 64, "".join(links))
                with urlopen(index + "numpy/", timeout=5) as reply:
                    numpy_links = _Links(reply.read().decode()).links
                self.assertEqual(len(numpy_links), 1)
                self.assertIn(numpy_hash, numpy_links[0])
                with urlopen(urljoin(index, cuda_link), timeout=5) as reply:
                    self.assertEqual(reply.read(), b"cuda")
            snapshot = catalog.ensure_snapshot(group, "torch")
            self.assertEqual(index_refresh.refresh(str(snapshot.pk), group.policy_revision), {"count": 2})
        self.assertEqual({(pypi.pk, "torch"), (cuda.pk, "torch"),
                          (pypi.pk, "numpy"), (cuda.pk, "numpy")}, set(seen))
        self.assertEqual(downloaded, [(cuda_name, cuda.pk, cuda_hash)])
        saved = Artifact.objects.get(snapshot__group=group, original_filename=cuda_name)
        self.assertEqual(saved.source_mirror_id, cuda.pk)
        online = index_refresh.lookup(snapshot, group.policy_revision)
        self.assertEqual({row["filename"] for row in online["files"]}, {cpu_name, cuda_name})
