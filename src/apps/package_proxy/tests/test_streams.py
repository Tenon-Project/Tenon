"""流式下载、镜像排序与故障切换行为。"""

import hashlib
from datetime import timedelta
from unittest.mock import Mock, patch

from django.test import TestCase
from django.utils import timezone

from src.apps.package_proxy.models import Artifact, Mirror, SourceGroup
from src.apps.package_proxy.services import catalog, health, outbound, streams, upstream
from src.apps.core.validation.network_rules import ResolvedOutboundUrl
from src.apps.package_proxy.services.leases import ATTEMPT_LEASE_SECONDS


class StreamTests(TestCase):
    """流式下载与镜像选择行为。"""

    def setUp(self):
        """预置源组、产物与下载声明。"""
        self.group = SourceGroup.objects.create(group_id="stream", name="stream")
        self.data = b"x" * streams.PART_SIZE + b"end"
        self.artifact = catalog.ensure_artifact(
            catalog.ensure_snapshot(self.group, "demo"), kind=Artifact.KIND_WHEEL,
            original_filename="demo.whl", source_url="https://example.org/demo.whl",
            sha256=hashlib.sha256(self.data).hexdigest(),
        )
        self.claim = catalog.claim_download(self.artifact, holder="worker")

    def test_private_file_redirect_scopes_auth_to_original_mirror(self):
        """私网文件重定向把鉴权限定在原始镜像。"""
        import httpx
        from src.apps.package_proxy.utils.crypto import encrypt_mirror_credentials

        self.group.index_hosts = ["https://example.org"]
        self.group.file_hosts = ["https://cdn.example"]
        self.group.save()
        self.artifact.group = self.group
        self.artifact.source_mirror = Mirror.objects.create(
            group=self.group, index_url="https://example.org/simple/", has_credentials=True,
            encrypted_credentials=encrypt_mirror_credentials("operator", "test-password"),
        )
        seen = []

        def handle(request):
            """模拟镜像 HTTP 端点：首次带鉴权并 302 重定向到 CDN。"""
            seen.append("authorization" in request.headers)
            if len(seen) == 1:
                return httpx.Response(302, headers={"Location": "https://cdn.example/file.whl"})
            return httpx.Response(200, headers={"Content-Length": "3"}, stream=httpx.ByteStream(b"end"))

        def resolve(url, **kwargs):
            """解析出站 URL 为固定公网地址，模拟 DNS 结果。"""
            scheme, host, port = outbound.origin(url)
            return ResolvedOutboundUrl(host, "8.8.8.8", port, url, scheme)
        def client_for(*args, **kwargs):
            """返回挂载 MockTransport 的 HTTP 客户端。"""
            return httpx.Client(transport=httpx.MockTransport(handle))
        with (patch.object(outbound, "resolve_outbound_url", side_effect=resolve),
              patch.object(outbound, "client_for", side_effect=client_for)):
            self.assertEqual(list(streams._chunks(self.artifact)), [3, b"end"])
        self.assertEqual(seen, [True, False])
        with self.assertRaises(upstream.UpstreamError):
            upstream._assert_host_allowed("http://example.org/file.whl", {"example.org"}, kind="文件")

    def test_discovered_public_cdn_download_and_redirect_rechecks_dns(self):
        """发现的公网 CDN 下载与重定向重新校验 DNS。"""
        import httpx
        self.artifact.source_mirror = Mirror.objects.create(
            group=self.group, index_url="https://pypi.org/simple",
        )
        self.artifact.source_url = "https://files.pythonhosted.org/demo.whl"
        visited = []

        def resolve(url, **kwargs):
            """解析出站 URL；rebind.example 指向链路本地地址以模拟 DNS 重绑定。"""
            scheme, host, port = outbound.origin(url)
            address = "169.254.169.254" if host == "rebind.example" else "8.8.8.8"
            return ResolvedOutboundUrl(host, address, port, url, scheme)

        def handle(request):
            """记录访问主机并返回固定内容。"""
            visited.append(request.url.host)
            return httpx.Response(200, headers={"Content-Length": "3"}, stream=httpx.ByteStream(b"end"))

        def client_for(*args, **kwargs):
            """返回挂载 MockTransport 的 HTTP 客户端。"""
            return httpx.Client(transport=httpx.MockTransport(handle))

        with (patch.object(outbound, "resolve_outbound_url", side_effect=resolve),
              patch.object(outbound, "client_for", side_effect=client_for)):
            self.assertEqual(list(streams._read_file(self.artifact)), [3, b"end"])
        self.assertEqual(visited, ["files.pythonhosted.org"])
        visited.clear()

        def redirect(request):
            """模拟重定向链：先跳公网 CDN，再跳 DNS 重绑定目标。"""
            visited.append(request.url.host)
            target = "https://cdn.example/pkg.whl" if len(visited) == 1 else "https://rebind.example/metadata"
            return httpx.Response(302, headers={"Location": target})

        with (patch.object(outbound, "resolve_outbound_url", side_effect=resolve),
              patch.object(outbound, "client_for", side_effect=lambda *a, **k: httpx.Client(transport=httpx.MockTransport(redirect)))):
            with self.assertRaises(upstream.UpstreamError):
                list(streams._read_file(self.artifact))
        self.assertEqual(visited, ["files.pythonhosted.org", "cdn.example"])

    def test_ranking_and_retry_after(self):
        """镜像排序与 Retry-After 处理。"""
        slow = Mirror.objects.create(group=self.group, index_url="https://a.example/simple",
                                     health_status="healthy", latency_ms=30)
        fast = Mirror.objects.create(group=self.group, index_url="https://b.example/simple",
                                     health_status="healthy", latency_ms=10)
        self.assertEqual(health.select_mirror(self.group), fast)
        slow.download_bps = 9999
        slow.save()
        self.assertEqual(health.select_mirror(self.group), slow)
        error = upstream.UpstreamError("limited", retry_after=120)
        with patch.object(upstream, "fetch_project_page", side_effect=[error, "page"]):
            self.assertEqual(health.fetch_with_source(slow, "demo"), (fast, "page"))
        fast.enabled = False
        fast.save()
        self.assertIsNone(health.select_mirror(self.group))

    def test_old_link_and_verified_file_failover(self):
        """旧链接与已验证文件的故障切换。"""
        from types import SimpleNamespace
        first = Mirror.objects.create(group=self.group, index_url="https://example.org/simple/")
        other = Mirror.objects.create(group=self.group, index_url="https://other.example/simple/")
        backup = Mirror.objects.create(group=self.group, index_url="https://z.example/simple/")
        seen = []

        def read(artifact, **kwargs):
            """模拟分块读取：首个镜像断流，切换后正常读完。"""
            seen.append(artifact.source_mirror)
            if artifact.source_mirror == first:
                yield 3
                raise streams.httpx.ReadError("断流")
            yield 3
            yield b"end"

        def index(mirror, name):
            """模拟索引页：仅备份镜像提供正确 sha256 摘要。"""
            digest = self.artifact.sha256 if mirror == backup else "0" * 64
            entry = SimpleNamespace(filename="demo.whl", hashes={"sha256": digest}, url=mirror.index_url + "demo.whl")
            return SimpleNamespace(page=SimpleNamespace(files=[entry]))

        self.assertIsNone(self.artifact.source_mirror_id)
        with patch.object(streams, "_read_file", read), patch.object(upstream, "fetch_project_page", index):
            self.assertEqual(list(streams._chunks(self.artifact)), [3, b"end"])
        self.assertEqual(seen, [first, backup])
        self.assertNotIn(other, seen)

    def test_rotation_fences_old_probe_and_resets_cooldown(self):
        """轮转围栏旧探测并重置冷却。"""
        from src.apps.package_proxy.services.mirrors import save_mirror
        mirror = Mirror.objects.create(group=self.group, index_url="https://example.org/simple/",
                                       health_status="down", retry_at=timezone.now() + timedelta(hours=1))
        save_mirror(self.group.group_id, mirror.index_url, ("user", "new"), revision=self.group.policy_revision)
        health._apply(mirror, "down", note="expired")
        self.assertEqual(health.select_mirror(self.group), mirror)
        result = upstream.FetchResult(page=None, elapsed_seconds=0.123, final_url=mirror.index_url, entries=())
        with patch.object(upstream, "fetch_project_page", return_value=result):
            health.fetch_with_source(mirror, "demo")
        mirror.refresh_from_db()
        self.assertEqual(mirror.latency_ms, 123)

    def test_join_and_publish(self):
        """合并分块并发布产物。"""
        attempt = self.claim.attempt
        def chunks(*args, **kwargs):
            """模拟分块生成：中途校验租约容量并拒绝并发下载声明。"""
            yield len(self.data)
            yield self.data[:-3]
            attempt.refresh_from_db()
            self.assertEqual(attempt.available_bytes, streams.PART_SIZE)
            self.assertIsNone(catalog.claim_download(self.artifact, holder="preheat"))
            yield self.data[-3:]
            attempt.refresh_from_db()
            self.assertEqual(attempt.available_bytes, streams.PART_SIZE)

        client = Mock()
        client.put_object.return_value.etag = "etag"
        with patch.object(streams, "_chunks", chunks), patch.object(streams, "notify"), \
                patch.object(streams, "get_s3_client", return_value=client), \
                patch.object(streams, "get_s3_bucket", return_value="bucket"):
            streams.download(self.claim)
        self.assertEqual(client.put_object.call_count, 2)
        self.assertEqual(len(client.compose_object.call_args.args[2]), 2)
        self.artifact.refresh_from_db()
        self.assertEqual(self.artifact.status, Artifact.STATUS_READY)
        self.assertEqual(self.artifact.size_bytes, len(self.data))

    def test_crash_releases_capacity_and_delays_cleanup(self):
        """崩溃释放容量并延迟清理。"""
        attempt = self.claim.attempt
        attempt.reserved_bytes = 123
        attempt.heartbeat = timezone.now() - timedelta(seconds=ATTEMPT_LEASE_SECONDS + 1)
        attempt.save()
        with patch.object(streams, "get_s3_client") as client:
            streams.cleanup_parts()
            client.assert_not_called()
        attempt.refresh_from_db()
        self.assertEqual(attempt.result, "failed")
        self.assertIsNone(attempt.cleaned_at)
        attempt.finished_at = timezone.now() - streams.READ_WINDOW - timedelta(seconds=1)
        attempt.save()
        with patch.object(streams, "get_s3_client") as client:
            client.return_value.list_objects.return_value = [Mock(object_name="chunk")]
            streams.cleanup_parts()
            self.assertEqual(client.return_value.remove_object.call_count, 2)
        attempt.refresh_from_db()
        self.assertIsNotNone(attempt.cleaned_at)

    def test_failover_stays_in_group(self):
        """故障切换保持在源组内。"""
        first = Mirror.objects.create(group=self.group, index_url="https://first.example/simple")
        second = Mirror.objects.create(group=self.group, index_url="https://second.example/simple")
        with patch.object(upstream, "fetch_project_page", side_effect=[upstream.UpstreamError("timeout"), "page"]) as get:
            self.assertEqual(health.fetch_available(first, "demo"), "page")
        self.assertEqual(get.call_args.args, (second, "demo"))
        self.assertEqual(health.select_mirror(self.group), second)
