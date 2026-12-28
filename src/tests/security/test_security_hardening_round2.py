"""安全加固回归（C-4 / H-2 / H-6 / M-5 / M-7 / M-9）。

- C-4：django-eventstream 全局频道订阅必须失败关闭，仅允许专属视图显式授权的频道。
- H-2：一次性下载票据只可用于只读资源端点，且 POST 等写请求永不接受票据认证。
- H-6：Git 安装/升级不得在请求路径同步 clone；后台任务结果与失败原因结构化回放。
- M-5：WebSocket 签名密钥绑定签发用户，跨用户领取失败且密钥一次性消费。
- M-7：轮询型 SSE 使用异步生成器，按终态结束。
- M-9：AI 命令评估叠加确定性风险下限，抵抗提示词注入。
"""
import asyncio
import time
from types import SimpleNamespace

import pytest
from django.core.cache import cache

from src.tests.security.fixtures import create_security_fixtures


class _FakeGetQuery:
    """模拟 QueryDict.getlist。"""

    def __init__(self, values: dict[str, list[str]] | None = None):
        """保存用于伪装的查询参数字典。"""
        self._values = values or {}

    def get(self, key, default=None):
        """返回键对应的首个值，缺省返回 default。"""
        values = self._values.get(key)
        return values[0] if values else default

    def getlist(self, key):
        """返回键对应的值列表。"""
        return list(self._values.get(key, []))


# --------------------------------------------------------------------------- C-4：SSE 频道失败关闭


class TestEventstreamChannelManager:
    """全局 SSE 频道管理器失败关闭。"""

    def test_direct_channel_query_is_rejected(self):
        """直接通过查询参数声明频道必须被拒绝。"""
        from django_eventstream.eventstream import EventPermissionError

        from Tenon.eventstream_channel_manager import TenonChannelManager

        manager = TenonChannelManager()
        request = SimpleNamespace(GET=_FakeGetQuery({"channel": ["screen"]}))

        with pytest.raises(EventPermissionError):
            manager.get_channels_for_request(request, {})

    def test_explicit_view_channels_are_allowed(self):
        """视图显式授权的频道声明应当放行。"""
        from Tenon.eventstream_channel_manager import TenonChannelManager

        manager = TenonChannelManager()
        request = SimpleNamespace(GET=_FakeGetQuery({}))

        assert manager.get_channels_for_request(request, {"channels": ["screen"]}) == {"screen"}
        assert manager.get_channels_for_request(request, {"channel": "dashboard"}) == {"dashboard"}
        assert manager.get_channels_for_request(
            request, {"format-channels": ["plugin-{plugin_id}"], "plugin_id": "demo"}
        ) == {"plugin-demo"}

    def test_settings_configure_fail_closed_manager(self):
        """全局设置必须指向失败关闭的频道管理器实现。"""
        from django.conf import settings

        assert settings.EVENTSTREAM_CHANNELMANAGER_CLASS.endswith("TenonChannelManager")


# --------------------------------------------------------------------------- H-2：下载票据只读范围


class TestDownloadTicketScope:
    """一次性下载票据的适用范围。"""

    def test_allowed_readonly_paths(self):
        """只读资源路径允许使用下载票据。"""
        from src.util.download_ticket_paths import is_download_ticket_path_allowed

        allowed = [
            "/api/users/me/avatar",
            "/api/help/assets/system/tenon/sample.png",
            "/api/nodes/import/template",
            "/api/nodes/terminal-records/download",
            "/api/nodes/00000000-0000-0000-0000-000000000001/files/download/" + "a" * 64,
            "/api/plugins/demo/static/frontend/index.js",
            "/api/audit/export",
        ]
        for path in allowed:
            assert is_download_ticket_path_allowed(path) is True, path

    def test_disallowed_paths(self):
        """敏感或写操作路径不允许使用下载票据。"""
        from src.util.download_ticket_paths import is_download_ticket_path_allowed

        denied = [
            "/api/events/",
            "/api/api_keys/grants/",
            "/api/oauth/mcp/stepup/ticket",
            "/api/users/",
            "/api/plugins/demo/install-git",
            "/api/nodes/00000000-0000-0000-0000-000000000001/files/download/",
            "",
        ]
        for path in denied:
            assert is_download_ticket_path_allowed(path) is False, path

    def test_middleware_rejects_non_read_methods(self):
        """POST 等写请求携带下载票据时中间件必须拒绝。"""
        from src.middleware.AuthMiddleware import AuthMiddleware

        middleware = AuthMiddleware(get_response=lambda request: None)
        request = SimpleNamespace(
            method="POST",
            path_info="/api/users/me/avatar",
            GET=_FakeGetQuery({"download_ticket": ["any-ticket"]}),
        )

        assert middleware._authenticate_download_ticket(request) is False

    def test_middleware_rejects_non_download_path_even_on_get(self):
        """GET 请求访问非下载路径时票据认证同样必须失败。"""
        from src.middleware.AuthMiddleware import AuthMiddleware

        middleware = AuthMiddleware(get_response=lambda request: None)
        request = SimpleNamespace(
            method="GET",
            path_info="/api/events/",
            GET=_FakeGetQuery({"download_ticket": ["any-ticket"]}),
        )

        assert middleware._authenticate_download_ticket(request) is False

    def test_eventstream_rejects_es_meta_channel_declaration(self):
        """全局 /api/events/ 拒绝 es-meta 频道声明旁路。"""
        from Tenon.urls import eventstream_events

        request = SimpleNamespace(GET=_FakeGetQuery({"es-meta": ["signed-token"]}))

        response = eventstream_events(request)

        assert b"forbidden" in response.content


# --------------------------------------------------------------------------- M-5：WebSocket 签名密钥绑定


@pytest.mark.django_db
class TestWsSigningKeyBinding:
    """一次性 WebSocket 签名密钥的归属校验与原子消费。"""

    def setup_method(self):
        """准备签名密钥归属校验所需的用户与缓存环境。"""
        users, _ = create_security_fixtures()
        self.owner = users["sec_super_admin"]
        self.other = users["sec_ordinary_user"]
        cache.clear()

    def _request(self, user, token: str):
        """构造携带 JWT 载荷与令牌查询参数的伪请求对象。"""
        return SimpleNamespace(
            jwt_payload=None,
            principal=SimpleNamespace(user_id=user.id),
            GET=_FakeGetQuery({"token": [token]}),
            META={},
        )

    def test_owner_can_consume_key_once(self):
        """密钥归属用户可领取一次，第二次领取即失效。"""
        from src.apps.node_manager.api.node_security import get_ws_signing_key
        from src.util.cache_keys import CACHE_PREFIX_WS_SIGNING_KEY

        token = "ws-signing-token-owner"
        cache.set(
            f"{CACHE_PREFIX_WS_SIGNING_KEY}{token}",
            {"key": "secret-key-value", "user_id": self.owner.id},
            timeout=60,
        )

        first = get_ws_signing_key(self._request(self.owner, token))
        second = get_ws_signing_key(self._request(self.owner, token))

        assert first.data["data"]["key"] == "secret-key-value"
        assert second.status_code == 404

    def test_other_user_cannot_consume_key(self):
        """非归属用户领取签名密钥必须失败且不泄漏密钥值。"""
        from src.apps.node_manager.api.node_security import get_ws_signing_key
        from src.util.cache_keys import CACHE_PREFIX_WS_SIGNING_KEY

        token = "ws-signing-token-foreign"
        cache.set(
            f"{CACHE_PREFIX_WS_SIGNING_KEY}{token}",
            {"key": "secret-key-value", "user_id": self.owner.id},
            timeout=60,
        )

        response = get_ws_signing_key(self._request(self.other, token))

        assert response.status_code == 404
        assert "secret-key-value" not in str(response.data)


# --------------------------------------------------------------------------- H-6：Git 任务异步化


@pytest.mark.django_db
class TestPluginGitTaskAsync:
    """插件 Git 任务：入参同步校验 + 后台执行 + 结构化回放。"""

    def setup_method(self):
        """清空缓存，避免任务去重状态跨用例残留。"""
        cache.clear()

    def test_git_source_resolution_keeps_format_validation(self):
        """Git 源解析保留地址格式校验，但不限制出站 IP 归属。"""
        from src.apps.plugin.core.manager import plugin_manager

        # 出站目标解析不做 IP 归属限制：私网/回环/元数据地址可作为 Git 源，
        # 地址格式与分支注入防护仍然生效。
        for url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:6379/repo.git",
            "http://10.0.0.5/repo.git",
        ):
            normalized, branch = plugin_manager._validate_git_source(url, None)
            assert normalized == url
            assert branch is None

        for url in (
            "ftp://10.0.0.5/repo.git",
            "http://bad host/repo.git",
        ):
            with pytest.raises(ValueError):
                plugin_manager._validate_git_source(url, None)

    def test_branch_injection_is_rejected(self):
        """分支参数中的命令注入形态必须被拒绝。"""
        from src.apps.plugin.core.manager import plugin_manager

        for branch in ("--upload-pack=touch /tmp/pwned", "-x", "main; rm -rf /"):
            with pytest.raises(ValueError):
                plugin_manager._validate_git_source("https://example.com/repo.git", branch)

    def test_allowed_source_normalizes_branch(self, monkeypatch):
        """合法 Git 源的分支参数应被规范化去空白。"""
        from src.apps.plugin.core.manager import plugin_manager

        # 出站地址校验依赖 DNS 解析；单元测试不触网，显式放行解析结果。
        import src.apps.core.validation.network_rules as network_rules

        monkeypatch.setattr(network_rules, "resolve_outbound_url", lambda url, **kw: url)
        monkeypatch.setattr(network_rules, "assert_outbound_host", lambda host, **kw: host)

        url, branch = plugin_manager._validate_git_source(
            "https://example.com/repo.git", "  release/1.0  "
        )

        assert url == "https://example.com/repo.git"
        assert branch == "release/1.0"

    def test_async_task_records_success(self, monkeypatch):
        """后台任务成功时应记录成功终态与插件标识。"""
        from src.apps.plugin.core.manager import plugin_manager

        import src.apps.core.validation.network_rules as network_rules

        monkeypatch.setattr(network_rules, "resolve_outbound_url", lambda url, **kw: url)
        monkeypatch.setattr(network_rules, "assert_outbound_host", lambda host, **kw: host)
        monkeypatch.setattr(
            plugin_manager,
            "install_from_git",
            lambda *args, **kwargs: {
                "status": "success",
                "plugin_id": "demo",
                "manifest": {"name": "Demo", "version": "1.0.0"},
            },
        )
        task = plugin_manager.start_git_task(
            kind="install",
            git_url="https://example.com/demo.git",
            operator_id=None,
        )
        # 等待后台线程写入终态（最多 5 秒）。
        deadline = time.monotonic() + 5
        record = plugin_manager.get_git_task(task["task_id"])
        while record is not None and record.get("status") == "running" and time.monotonic() < deadline:
            time.sleep(0.05)
            record = plugin_manager.get_git_task(task["task_id"])

        assert record is not None
        assert record["status"] == "succeeded"
        assert record["result"]["plugin_id"] == "demo"

    def test_async_task_records_structured_failure(self, monkeypatch):
        """后台任务失败时应记录结构化错误码与缺失依赖明细。"""
        from src.apps.plugin.core.manager import PluginDependencyError, plugin_manager

        import src.apps.core.validation.network_rules as network_rules

        monkeypatch.setattr(network_rules, "resolve_outbound_url", lambda url, **kw: url)
        monkeypatch.setattr(network_rules, "assert_outbound_host", lambda host, **kw: host)

        def _raise(*args, **kwargs):
            """模拟安装过程抛出依赖缺失异常。"""
            raise PluginDependencyError("demo", ["base-plugin"])

        monkeypatch.setattr(plugin_manager, "install_from_git", _raise)
        task = plugin_manager.start_git_task(
            kind="install",
            git_url="https://example.com/demo.git",
        )
        deadline = time.monotonic() + 5
        record = plugin_manager.get_git_task(task["task_id"])
        while record is not None and record.get("status") == "running" and time.monotonic() < deadline:
            time.sleep(0.05)
            record = plugin_manager.get_git_task(task["task_id"])

        assert record is not None
        assert record["status"] == "failed"
        assert record["error_code"] == "PLUGIN_DEPENDENCY_MISSING"
        assert record["error_data"]["missing_or_disabled_dependencies"] == ["base-plugin"]

    def test_unknown_task_returns_none(self):
        """查询不存在的任务 id 应返回 None。"""
        from src.apps.plugin.core.manager import plugin_manager

        assert plugin_manager.get_git_task("00000000-0000-0000-0000-000000000000") is None


# --------------------------------------------------------------------------- M-7：轮询型 SSE


class TestPollingSseResponse:
    """轮询型 SSE 异步生成器。"""

    def test_emits_events_and_stops_on_done(self):
        """产出事件后收到 done 终态应立即结束迭代。"""
        from src.util.sse_stream import SSEPollResult, _polling_event_iterator

        calls = {"count": 0}

        def producer() -> SSEPollResult:
            """记录调用次数并返回带 done 标记的轮询结果。"""
            calls["count"] += 1
            return SSEPollResult(events=(("progress", {"done": True}),), done=True)

        async def _collect() -> str:
            """排空异步迭代器并拼接所有分片。"""
            chunks: list[str] = []
            async for chunk in _polling_event_iterator(
                producer, interval_seconds=0.01, max_duration_seconds=1
            ):
                chunks.append(chunk)
            return "".join(chunks)

        body = asyncio.run(_collect())

        assert "event: progress" in body
        assert calls["count"] == 1

    def test_stops_at_deadline(self):
        """超过最大时长后应输出 timeout 事件并停止。"""
        from src.util.sse_stream import SSEPollResult, _polling_event_iterator

        def producer() -> SSEPollResult:
            """始终返回未完成状态，用于触发超时分支。"""
            return SSEPollResult(events=(), done=False)

        async def _collect() -> str:
            """排空异步迭代器并拼接所有分片。"""
            chunks: list[str] = []
            async for chunk in _polling_event_iterator(
                producer, interval_seconds=0.01, max_duration_seconds=0
            ):
                chunks.append(chunk)
            return "".join(chunks)

        body = asyncio.run(_collect())

        assert "event: timeout" in body


class TestPluginGitTaskDedupe:
    """同一目标同一类型只允许一个运行中的 Git 任务。"""

    def setup_method(self):
        """清空缓存，确保去重状态从干净环境开始。"""
        cache.clear()

    @pytest.mark.django_db
    def test_running_task_is_deduplicated(self, monkeypatch):
        """同目标同类型的运行中任务应被去重并复用同一 task_id。"""
        from src.apps.plugin.core.manager import plugin_manager

        import src.apps.core.validation.network_rules as network_rules

        monkeypatch.setattr(network_rules, "resolve_outbound_url", lambda url, **kw: url)
        monkeypatch.setattr(network_rules, "assert_outbound_host", lambda host, **kw: host)

        first = plugin_manager.start_git_task(
            kind="check_update",
            git_url="https://example.com/demo.git",
            plugin_id="dedupe-demo",
        )
        second = plugin_manager.start_git_task(
            kind="check_update",
            git_url="https://example.com/demo.git",
            plugin_id="dedupe-demo",
        )

        assert second["task_id"] == first["task_id"]
        assert second.get("deduplicated") is True
        assert first["task_id"] != "" and first["task_id"] is not None


