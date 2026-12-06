"""MCP 目录投影单测：防枚举（低档 token 看不到高档工具）、
requires_approval 的 WRITE 升档、300s 缓存分片、失效钩子、find_tool_row。

目录读取本身经 available_tools 走权限过滤（同步 ORM，无跨线程写）。
"""
from __future__ import annotations

import pytest

from src.apps.agent.tools import registry
from src.apps.agent.tools.base import RiskLevel
from src.apps.core.api_key.models import _RiskMax
from src.apps.mcp.services import catalog as cat
from src.apps.mcp.tests import conftest as tc
from src.apps.user_manager.models import User
from src.util.cache_keys import CACHE_PREFIX_MCP_TOOLCATALOG

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _guard(mcp_tool_guard, mcp_cache):
    return (mcp_tool_guard, mcp_cache)


def _register(names_risks: dict[str, RiskLevel]) -> None:
    """注册一批测试工具（handler 全有；requires_approval 默认 False）。"""
    specs = [
        tc._call_spec(name, risk, handler=tc._read_handler)
        for name, risk in names_risks.items()
    ]
    registry.register_tool_specs(tc._GUARD_MODULE, specs)


def _plain_subject(name: str) -> User:
    """带 useAgent 的普通主体（非超管）。"""
    user = User.objects.create(
        userName=f"cat_{name}_{User.objects.count()}",
        password="x",
        passwordSalt=f"cat-salt-{name}",
        disable=False,
    )
    tc._grant_use_agent(user)
    return user


class TestListToolsEnumeration:
    """防枚举：catalog 按 min(token 档, 凭据上限) 分片裁。"""

    def test_public_read_and_write_visible_to_write_token(self) -> None:
        subject = _plain_subject("a")
        _register({"cat_read": RiskLevel.READ, "cat_write": RiskLevel.WRITE})
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("write"), risk_max_level=_RiskMax.level("system"))
        names = {row.name for row in rows}
        assert "cat_read" in names and "cat_write" in names

    def test_read_token_cannot_see_write_tool(self) -> None:
        subject = _plain_subject("b")
        _register({"cat_read": RiskLevel.READ, "cat_write": RiskLevel.WRITE})
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("read"), risk_max_level=_RiskMax.level("system"))
        names = {row.name for row in rows}
        assert "cat_read" in names
        assert "cat_write" not in names

    def test_danger_tool_hidden_from_write_token_even_at_ceiling(self) -> None:
        subject = _plain_subject("c")
        _register({"cat_danger": RiskLevel.DANGER, "cat_write": RiskLevel.WRITE})
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("write"), risk_max_level=_RiskMax.level("system"))
        names = {row.name for row in rows}
        # 写档 token：write 可见；danger 被挡（防枚举）
        assert "cat_write" in names and "cat_danger" not in names
        # system 档 token：两者都可见（宿主内置工具同在看目录内是正常事实）
        rows_hi = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        hi_names = {row.name for row in rows_hi}
        assert "cat_danger" in hi_names and "cat_write" in hi_names

    def test_requires_approval_write_projects_as_danger(self) -> None:
        subject = _plain_subject("d")
        spec = tc._call_spec("cat_approved_write", RiskLevel.WRITE, handler=tc._write_handler, requires_approval=True)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        rows_hi = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        row = cat.find_tool_row(rows_hi, "cat_approved_write")
        assert row is not None
        # 投影档升 danger：write token 看不到
        rows_write = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("write"), risk_max_level=_RiskMax.level("system"))
        assert cat.find_tool_row(rows_write, "cat_approved_write") is None
        assert row.required_scope == "mcp:danger"
        assert "risk=" in row.description and "mcp:danger" in row.description

    def test_missing_use_agent_subject_returns_empty(self) -> None:
        # 无 useAgent 且非超管：available_tools PyErr —— 目录结果绝对不能泄漏工具名
        subject = User.objects.create(
            userName=f"cat_noperm_{User.objects.count()}", password="x",
            passwordSalt=f"cat-np-{User.objects.count()}", disable=False,
        )
        _register({"cat_read": RiskLevel.READ})
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        assert rows == ()

    def test_disabled_subject_returns_empty(self) -> None:
        subject = _plain_subject("e")
        _register({"cat_read": RiskLevel.READ})
        subject.disable = True
        subject.save(update_fields=["disable"])
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        assert rows == ()

    def test_unknown_subject_returns_empty(self) -> None:
        rows = cat.list_tools(subject_user_id=999999, token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        assert rows == ()

    def test_tool_without_handler_no_projected(self) -> None:
        subject = _plain_subject("f")
        spec = tc._call_spec("cat_no_handler", RiskLevel.READ, handler=None)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        assert cat.find_tool_row(rows, "cat_no_handler") is None

    def test_danger_description_marks_stepup(self) -> None:
        subject = _plain_subject("g")
        _register({"cat_danger": RiskLevel.DANGER})
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        row = cat.find_tool_row(rows, "cat_danger")
        assert row is not None
        assert "risk=danger" in row.description
        assert "step-up" in row.description.lower()
        assert row.required_scope == "mcp:danger"
        assert row.risk_level == "danger"
        assert row.input_schema["type"] == "object"


class TestCatalogCache:
    """300s 分片缓存 + 失效。"""

    def test_cached_list_tools_roundtrip_and_second_read_hitts_cache(self, mcp_cache) -> None:
        subject = _plain_subject("cache-1")
        _register({"cat_read": RiskLevel.READ})
        key_level = _RiskMax.level("system")
        rows1 = cat.cached_list_tools(subject_user_id=int(subject.pk), token_level=key_level, risk_max_level=key_level)
        assert any(r.name == "cat_read" for r in rows1)
        raw = cache_get_tool_catalog(int(subject.pk), key_level)
        assert raw is not None and isinstance(raw, list)
        assert any(row["name"] == "cat_read" for row in raw)
        # 再读走缓存：结果集一致（含宿主工具全集）
        rows2 = cat.cached_list_tools(subject_user_id=int(subject.pk), token_level=key_level, risk_max_level=key_level)
        assert [r.name for r in rows1] == [r.name for r in rows2]

    def test_invalidate_catalog_cache_drops_all_shards(self, mcp_cache) -> None:
        from django.core.cache import cache

        subject = _plain_subject("cache-2")
        _register({"cat_read": RiskLevel.READ})
        rows = cat.cached_list_tools(subject_user_id=int(subject.pk), token_level=2, risk_max_level=3)
        assert any(r.name == "cat_read" for r in rows)
        first = cache_get_tool_catalog(int(subject.pk), 2)
        assert first is not None
        cat.invalidate_catalog_cache(int(subject.pk))
        for level in range(_RiskMax.level(_RiskMax.SYSTEM) + 1):
            assert cache_get_tool_catalog(int(subject.pk), level) is None

    def test_invalidate_all_catalog_cache_scans_sweep(self, mcp_cache) -> None:
        from django.core.cache import cache

        s1 = _plain_subject("sweep-1")
        s2 = _plain_subject("sweep-2")
        _register({"cat_read": RiskLevel.READ})
        ep = cat._catalog_epoch()
        cat.cached_list_tools(subject_user_id=int(s1.pk), token_level=3, risk_max_level=3)
        cat.cached_list_tools(subject_user_id=int(s2.pk), token_level=1, risk_max_level=3)
        before = cat.cached_list_tools(subject_user_id=int(s1.pk), token_level=3, risk_max_level=3)
        assert any(r.name == "cat_read" for r in before)
        sentinel = "mcp_catalog_ep_sentinel"
        cache.set(sentinel, "keep")
        cat.invalidate_all_catalog_cache()
        if _redis_scan_available():
            # Redis 可用：SCAN 前缀精清当前代两主体分片；代次不动。
            assert cache_get_tool_catalog(int(s1.pk), 3) is None
            assert cache_get_tool_catalog(int(s2.pk), 1) is None
            assert cat._catalog_epoch() == ep
        else:
            # 降级路径：代次 +1 换键空间（**不做 cache.clear()**）——旧代分片
            # 保留（300s TTL 自然过期）、新代键必空、其它模块键不被惊扰。
            assert cat._catalog_epoch() == ep + 1
            old_key = f"{CACHE_PREFIX_MCP_TOOLCATALOG}{ep}:{s1.pk}:3"
            new_key = f"{CACHE_PREFIX_MCP_TOOLCATALOG}{ep + 1}:{s1.pk}:3"
            assert cache.get(old_key) is not None, "旧代分片应保留待 TTL 过期"
            assert cache.get(new_key) is None, "新代键分区必须为空"
            assert cache.get(sentinel) is not None, "降级不得惊扰非本模块缓存键"

    def test_cache_sharding_by_level_isolated(self, mcp_cache) -> None:
        """分片键不同（token 档 vs 凭据档）：互不污染。"""
        subject = _plain_subject("shard")
        _register({"cat_read": RiskLevel.READ, "cat_danger": RiskLevel.DANGER})
        low = cat.cached_list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("read"), risk_max_level=_RiskMax.level("system"))
        high = cat.cached_list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        low_names = {r.name for r in low}
        high_names = {r.name for r in high}
        assert "cat_read" in low_names and "cat_danger" not in low_names
        assert "cat_read" in high_names and "cat_danger" in high_names


def _redis_scan_available() -> bool:
    """本环境能否走 Redis SCAN 精清路径（无 Redis/locmem 时为代次降级）。"""
    try:
        from src.util.redis_client import get_redis_client

        client = get_redis_client(None)
        for _ in client.scan_iter(match="mcp:tool_catalog_epoch__probe__", count=1):
            break
        return True
    except Exception:  # noqa: BLE001
        return False


def cache_get_tool_catalog(subject_user_id: int, level: int) -> object:
    """读目录缓存分片（缓存键格式与 _cache_key 一致：代次 + 主体 + 档位）。"""
    from django.core.cache import cache

    epoch = cat._catalog_epoch()
    candidate = (
        f"{CACHE_PREFIX_MCP_TOOLCATALOG}{epoch}:"
        f"{subject_user_id}:{min(level, _RiskMax.level(_RiskMax.SYSTEM))}"
    )
    return cache.get(candidate)
