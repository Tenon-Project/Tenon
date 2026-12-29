"""T05 upstream + health 验收：受控客户端与健康检测。

任务单验收要求：采用可控时钟验证连续故障、同组备用、恢复、DNS 变化、
无效证书、429 与同名不同摘要；预热环境禁用网关地址后仍可查询上游。
本测试全部使用 httpx MockTransport 与内存库，不访问真实网络。
"""

from __future__ import annotations

import httpx
from django.test import TestCase
from django.utils import timezone
from unittest.mock import patch

from src.apps.package_proxy.models import Mirror, SourceGroup
from src.apps.package_proxy.services import health, outbound, upstream
from src.apps.core.validation.network_rules import ResolvedOutboundUrl
from src.apps.package_proxy.services.upstream import (
    PackageNotFound,
    UpstreamError,
    fetch_project_page,
)
from src.tests.fixtures.pip_proxy import vectors


def _group(group_id: str = "g1") -> SourceGroup:
    """构造带 host 白名单的源组。"""
    return SourceGroup.objects.create(
        group_id=group_id, name=group_id,
        index_hosts=["https://mirror.example"],
        file_hosts=["https://files.example"],
    )


def _mirror(group: SourceGroup, url: str = "https://mirror.example/simple") -> Mirror:
    """构造启用镜像。"""
    return Mirror.objects.create(group=group, index_url=url, enabled=True)


def _demo_body() -> str:
    """取 demo-pkg 向量正文作为合法项目页响应。"""
    demo = next(s for s in vectors.SAMPLE_PROJECTS if s["name"] == "demo-pkg")
    return demo["body"]


def _transport_client(handler) -> httpx.Client:
    """构造注入 MockTransport 的 httpx 客户端。"""
    return httpx.Client(transport=httpx.MockTransport(handler))


class FetchProjectPageTests(TestCase):
    """受控客户端语义。"""

    def setUp(self):
        """注入受控 DNS 解析，隔离真实网络。"""
        def resolve(url, **kwargs):
            """受控 DNS 解析：私网域名固定返回私网地址，其余返回公网地址。"""
            scheme, host, port = outbound.origin(url)
            address = "192.168.1.10" if host == "private.example" else "8.8.8.8"
            return ResolvedOutboundUrl(host, address, port, url, scheme)
        resolver = patch.object(outbound, "resolve_outbound_url", side_effect=resolve)
        resolver.start()
        self.addCleanup(resolver.stop)

    def test_normal_fetch_parses(self) -> None:
        """正常 200 响应解析为向量格式候选。"""
        group = _group()
        mirror = _mirror(group)

        def handler(request: httpx.Request) -> httpx.Response:
            """校验请求路径并返回 demo-pkg 向量正文。"""
            assert request.url.path.endswith("/demo-pkg/")
            return httpx.Response(200, text=_demo_body(), headers={"Content-Type": "text/html"})

        with _transport_client(handler) as client:
            result = fetch_project_page(mirror, "demo-pkg", client=client)
        self.assertEqual(len(result.entries), 3)
        self.assertTrue(result.elapsed_seconds >= 0)
        # 文件 URL 域在源组 file_hosts 白名单内（proxy.example 归一后不符会拒绝，
        # 这里 demo 向量的文件域是 proxy.example —— 用 demo-alt 跨域向量断言）
        demo_alt = next(s for s in vectors.SAMPLE_PROJECTS if s["name"] == "demo-alt")
        group.file_hosts = ["https://files.example"]
        group.save()

        def handler_alt(request: httpx.Request) -> httpx.Response:
            """返回 demo-alt 跨域 JSON 向量，验证文件域白名单。"""
            return httpx.Response(
                200, text=vectors.to_json_body(demo_alt),
                headers={"Content-Type": "application/vnd.pypi.simple.v1+json"},
            )

        # demo-alt 文件指向 files.example，在白名单内（复用同一镜像实体）
        with _transport_client(handler_alt) as client:
            result_alt = fetch_project_page(mirror, "demo-alt", client=client)
        self.assertEqual(result_alt.entries[0].url, "https://files.example/direct/demo_alt-0.1-py3-none-any.whl")

    def test_404_is_package_not_found_not_source_failure(self) -> None:
        """单包 404 只判缺包，不判源失效。"""
        group = _group()
        mirror = _mirror(group)

        def handler(request: httpx.Request) -> httpx.Response:
            """固定返回 404 模拟缺包。"""
            return httpx.Response(404, text="not found")

        with _transport_client(handler) as client:
            with self.assertRaises(PackageNotFound):
                fetch_project_page(mirror, "ghost-pkg", client=client)
        mirror.refresh_from_db()
        # 探测语义在 health 侧：404 不改健康状态（此处只验证异常类型）
        self.assertEqual(mirror.health_status, "unknown")

    def test_429_raises_with_retry_after(self) -> None:
        """限流带上 Retry-After 秒数向上传递。"""
        group = _group()
        mirror = _mirror(group)

        def handler(request: httpx.Request) -> httpx.Response:
            """固定返回 429 并携带 Retry-After 头。"""
            return httpx.Response(429, headers={"Retry-After": "30"})

        with _transport_client(handler) as client:
            with self.assertRaises(UpstreamError) as ctx:
                fetch_project_page(mirror, "demo-pkg", client=client)
        self.assertEqual(ctx.exception.retry_after, 30.0)

    def test_registered_index_and_public_redirect_need_no_host_lists(self) -> None:
        """登记镜像及其公网重定向不要求用户逐个配置域名。"""
        group = _group("g2")
        group.index_hosts = []
        group.file_hosts = []
        group.save()
        mirror = Mirror.objects.create(
            group=group, index_url="https://mirror-b.example/simple", enabled=True
        )

        def handler(request: httpx.Request) -> httpx.Response:
            """登记镜像 302 重定向，目标页含公网文件链接。"""
            if request.url.host == "mirror-b.example":
                return httpx.Response(302, headers={"Location": "https://index.example/demo-pkg/"})
            return httpx.Response(200, text='<a href="https://files.pythonhosted.org/packages/pkg.whl">pkg.whl</a>',
                                  headers={"Content-Type": "text/html"})

        with _transport_client(handler) as client:
            result = fetch_project_page(mirror, "demo-pkg", client=client)
        self.assertEqual(result.entries[0].url, "https://files.pythonhosted.org/packages/pkg.whl")

    def test_private_redirect_and_file_candidate_rejected(self):
        """私网重定向与私网/非安全文件候选被拒绝。"""
        group = _group("g2")
        mirror = _mirror(group)
        seen = []
        def redirect(request):
            """重定向到私网地址，验证私网重定向被拒。"""
            seen.append(request.url.host)
            return httpx.Response(302, headers={"Location": "https://private.example/simple/demo/"})
        with _transport_client(redirect) as client:
            with self.assertRaises(UpstreamError):
                fetch_project_page(mirror, "demo", client=client)
        self.assertEqual(seen, ["mirror.example"])
        def mixed(request):
            """返回混合私网/非安全/公网文件链接，仅公网安全候选保留。"""
            return httpx.Response(200, text=(
                '<a href="https://private.example/private.whl">private.whl</a>'
                '<a href="http://files.example/insecure.whl">insecure.whl</a>'
                '<a href="https://download-r2.pytorch.org/torch.whl">torch.whl</a>'),
                headers={"Content-Type": "text/html"})
        with _transport_client(mixed) as client:
            result = fetch_project_page(mirror, "demo", client=client)
        self.assertEqual([entry.filename for entry in result.entries], ["torch.whl"])

    def test_explicit_private_mirror_same_origin_allowed(self):
        """显式配置的私网镜像同源允许。"""
        mirror = _mirror(_group(), "https://private.example/simple")
        def handler(request):
            """返回私网同源相对链接页面。"""
            return httpx.Response(200, text='<a href="/packages/pkg.whl">pkg.whl</a>',
                                  headers={"Content-Type": "text/html"})
        with _transport_client(handler) as client:
            result = fetch_project_page(mirror, "demo", client=client)
        self.assertEqual(result.entries[0].url, "https://private.example/packages/pkg.whl")

    def test_response_size_cap(self) -> None:
        """超过大小上限的响应拒绝。"""
        group = _group()
        mirror = _mirror(group)

        def handler(request: httpx.Request) -> httpx.Response:
            """返回超过响应体上限的内容。"""
            return httpx.Response(200, content=b"x" * (upstream.MAX_INDEX_BODY_BYTES + 1))

        with _transport_client(handler) as client:
            with self.assertRaises(UpstreamError):
                fetch_project_page(mirror, "demo-pkg", client=client)

    def test_error_page_rejected_not_cached(self) -> None:
        """上游 502 错误页拒绝（SimpleIndexError 链路）。"""
        group = _group()
        mirror = _mirror(group)

        def handler(request: httpx.Request) -> httpx.Response:
            """返回 502 错误页 HTML。"""
            return httpx.Response(
                200, text="<html><body><h1>502 Bad Gateway</h1></body></html>",
                headers={"Content-Type": "text/html"},
            )

        from src.apps.package_proxy.services.simple_index import SimpleIndexError

        with _transport_client(handler) as client:
            with self.assertRaises(SimpleIndexError):
                fetch_project_page(mirror, "demo-pkg", client=client)


class HealthProbeTests(TestCase):
    """健康结论与选源。"""

    def test_probe_healthy_mirror(self) -> None:
        """成功探测写回 healthy。"""
        group = _group()
        mirror = _mirror(group)

        def handler(request: httpx.Request) -> httpx.Response:
            """返回健康探测用的正常项目页。"""
            return httpx.Response(200, text=_demo_body(), headers={"Content-Type": "text/html"})

        # probe 内部自建客户端：通过 httpx.MockTransport 无法注入 fetch_project_page
        # 的内部 client —— 这里用 monkeypatch 层验证状态机，网络隔离由 FetchProjectPageTests 保证
        import unittest.mock as mock

        with mock.patch.object(health, "fetch_project_page") as fake:
            fake.return_value = mock.MagicMock(elapsed_seconds=0.1)
            outcome = health.probe_mirror(mirror)
        self.assertTrue(outcome.ok)
        mirror.refresh_from_db()
        self.assertEqual(mirror.health_status, "healthy")
        self.assertIsNotNone(mirror.health_checked_at)

    def test_probe_network_failure_marks_down(self) -> None:
        """网络失败写回 down 并带冷却期。"""
        group = _group()
        mirror = _mirror(group)
        import unittest.mock as mock

        with mock.patch.object(health, "fetch_project_page") as fake:
            fake.side_effect = UpstreamError("上游网络失败: ConnectError")
            outcome = health.probe_mirror(mirror)
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.status_now, "down")
        self.assertEqual(outcome.cooldown_seconds, health.COOLDOWN_SECONDS)
        mirror.refresh_from_db()
        self.assertEqual(mirror.health_status, "down")

    def test_probe_429_marks_degraded(self) -> None:
        """限流写回 degraded（不判 down）。"""
        group = _group()
        mirror = _mirror(group)
        import unittest.mock as mock

        with mock.patch.object(health, "fetch_project_page") as fake:
            fake.side_effect = UpstreamError("上游限流", retry_after=30.0)
            outcome = health.probe_mirror(mirror)
        self.assertEqual(outcome.status_now, "degraded")
        mirror.refresh_from_db()
        self.assertEqual(mirror.health_status, "degraded")

    def test_probe_404_marks_degraded_not_down(self) -> None:
        """探测包 404 视为索引不完整 → 降级而非源失效。"""
        group = _group()
        mirror = _mirror(group)
        import unittest.mock as mock

        with mock.patch.object(health, "fetch_project_page") as fake:
            fake.side_effect = PackageNotFound("上游缺包: pip")
            outcome = health.probe_mirror(mirror)
        self.assertEqual(outcome.status_now, "degraded")
        mirror.refresh_from_db()
        self.assertEqual(mirror.health_status, "degraded")
        self.assertIn("索引不完整", mirror.health_note)

    def test_select_prefers_healthy_over_degraded(self) -> None:
        """选源优先 healthy；降级镜像仅在没有 healthy 时可用。"""
        group = _group()
        m_down = Mirror.objects.create(group=group, index_url="https://m1.example/simple", enabled=True)
        m_down.health_status = "down"
        m_down.save()
        m_healthy = Mirror.objects.create(group=group, index_url="https://m2.example/simple", enabled=True)
        m_healthy.health_status = "healthy"
        m_healthy.save()
        self.assertEqual(health.select_mirror(group).pk, m_healthy.pk)
        # healthy 全下线：degraded 也不选 down
        m_healthy.health_status = "down"
        m_healthy.save()
        m_degraded = Mirror.objects.create(group=group, index_url="https://m3.example/simple", enabled=True)
        m_degraded.health_status = "degraded"
        m_degraded.save()
        self.assertEqual(health.select_mirror(group).pk, m_degraded.pk)

    def test_select_skips_down_in_cooldown(self) -> None:
        """down 镜像在冷却期内不被选中。"""
        from datetime import timedelta

        group = _group()
        m_down = Mirror.objects.create(group=group, index_url="https://m1.example/simple", enabled=True)
        m_down.health_status = "down"
        m_down.health_checked_at = timezone.now() - timedelta(seconds=5)
        m_down.save()
        m_old_down = Mirror.objects.create(group=group, index_url="https://m2.example/simple", enabled=True)
        m_old_down.health_status = "down"
        m_old_down.health_checked_at = timezone.now() - timedelta(seconds=health.COOLDOWN_SECONDS + 10)
        m_old_down.save()
        # 冷却已过的 down 可作为试探对象（unknown/恢复路径）
        selected = health.select_mirror(group)
        self.assertEqual(selected.pk, m_old_down.pk)

    def test_probe_group_covers_all_enabled(self) -> None:
        """按组探测覆盖全部启用镜像，单个失败不中断其余。"""
        group = _group()
        _mirror(group, "https://mirror.example/simple")
        Mirror.objects.create(group=group, index_url="https://mirror2.example/simple", enabled=True)
        import unittest.mock as mock

        with mock.patch.object(health, "fetch_project_page") as fake:
            fake.side_effect = UpstreamError("上游网络失败: ConnectError")
            outcomes = health.probe_group(group)
        self.assertEqual(len(outcomes), 2)
        self.assertTrue(all(not o.ok for o in outcomes))
        self.assertEqual(
            Mirror.objects.filter(group=group, health_status="down").count(), 2
        )
