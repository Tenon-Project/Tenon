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
    """自动启用注册表快照保护与缓存隔离。

    Args:
        mcp_tool_guard: 工具注册表快照保护 fixture。
        mcp_cache: 缓存隔离 fixture。

    Returns:
        二元组 ``(mcp_tool_guard, mcp_cache)``。
    """
    return (mcp_tool_guard, mcp_cache)


def _register(names_risks: dict[str, RiskLevel]) -> None:
    """批量注册测试工具（均带 handler，``requires_approval`` 默认 False）。

    Args:
        names_risks: 工具名到风险等级的映射。
    """
    specs = [
        tc._call_spec(name, risk, handler=tc._read_handler)
        for name, risk in names_risks.items()
    ]
    registry.register_tool_specs(tc._GUARD_MODULE, specs)


def _plain_subject(name: str) -> User:
    """创建具备 ``agent.use`` 权限的普通执行主体（非超管）。

    Args:
        name: 用户名标识符片段。

    Returns:
        新创建的 ``User`` 实例。
    """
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
        """验证 write 档令牌可同时看到 READ 与 WRITE 工具。"""
        subject = _plain_subject("a")
        _register({"cat_read": RiskLevel.READ, "cat_write": RiskLevel.WRITE})
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("write"), risk_max_level=_RiskMax.level("system"))
        names = {row.name for row in rows}
        assert "cat_read" in names and "cat_write" in names

    def test_read_token_cannot_see_write_tool(self) -> None:
        """验证 read 档令牌看不到 WRITE 工具。"""
        subject = _plain_subject("b")
        _register({"cat_read": RiskLevel.READ, "cat_write": RiskLevel.WRITE})
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("read"), risk_max_level=_RiskMax.level("system"))
        names = {row.name for row in rows}
        assert "cat_read" in names
        assert "cat_write" not in names

    def test_danger_tool_hidden_from_write_token_even_at_ceiling(self) -> None:
        """验证即使凭据上限为 system，write 档令牌仍看不到 DANGER 工具。"""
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
        """验证声明 ``requires_approval`` 的 WRITE 工具按 danger 档投影。"""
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

    def test_approval_read_requires_danger_in_both_scope_and_ceiling(self) -> None:
        subject = _plain_subject("approved_read")
        spec = tc._call_spec("cat_approved_read", RiskLevel.READ, handler=tc._read_handler, requires_approval=True)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        for token, ceiling in (("read", "system"), ("write", "system"), ("system", "write"), ("danger", "danger")):
            rows = cat.list_tools(subject_user_id=subject.pk, token_level=_RiskMax.level(token),
                                  risk_max_level=_RiskMax.level(ceiling))
            assert (cat.find_tool_row(rows, spec.name) is not None) == (token == ceiling == "danger")

    def test_missing_use_agent_subject_returns_empty(self) -> None:
        """验证缺少 ``agent.use`` 权限的主体返回空目录。"""
        # 无 agent.use 且非超管：available_tools 抛权限异常，目录结果绝不能泄漏工具名
        subject = User.objects.create(
            userName=f"cat_noperm_{User.objects.count()}", password="x",
            passwordSalt=f"cat-np-{User.objects.count()}", disable=False,
        )
        _register({"cat_read": RiskLevel.READ})
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        assert rows == ()

    def test_disabled_subject_returns_empty(self) -> None:
        """验证被禁用的执行主体返回空目录。"""
        subject = _plain_subject("e")
        _register({"cat_read": RiskLevel.READ})
        subject.disable = True
        subject.save(update_fields=["disable"])
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        assert rows == ()

    def test_unknown_subject_returns_empty(self) -> None:
        """验证不存在的执行主体返回空目录。"""
        rows = cat.list_tools(subject_user_id=999999, token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        assert rows == ()

    def test_tool_without_handler_no_projected(self) -> None:
        """验证未提供 handler 的工具不会出现在目录投影中。"""
        subject = _plain_subject("f")
        spec = tc._call_spec("cat_no_handler", RiskLevel.READ, handler=None)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        rows = cat.list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        assert cat.find_tool_row(rows, "cat_no_handler") is None

    def test_danger_description_marks_stepup(self) -> None:
        """验证高危工具投影描述附加风险与 step-up 标注。"""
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
        """验证目录读取写入分片缓存且二次读取结果一致。

        Args:
            mcp_cache: 缓存隔离 fixture。
        """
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
        """验证按主体失效目录缓存时清除其全部档位分片。

        Args:
            mcp_cache: 缓存隔离 fixture。
        """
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
        """验证全量失效在 Redis SCAN 精清与代次轮换降级两条路径下均正确。

        Args:
            mcp_cache: 缓存隔离 fixture。
        """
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
        """验证不同档位的缓存分片互不污染。

        Args:
            mcp_cache: 缓存隔离 fixture。
        """
        subject = _plain_subject("shard")
        _register({"cat_read": RiskLevel.READ, "cat_danger": RiskLevel.DANGER})
        low = cat.cached_list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("read"), risk_max_level=_RiskMax.level("system"))
        high = cat.cached_list_tools(subject_user_id=int(subject.pk), token_level=_RiskMax.level("system"), risk_max_level=_RiskMax.level("system"))
        low_names = {r.name for r in low}
        high_names = {r.name for r in high}
        assert "cat_read" in low_names and "cat_danger" not in low_names
        assert "cat_read" in high_names and "cat_danger" in high_names


def _redis_scan_available() -> bool:
    """探测当前环境是否支持 Redis SCAN 精清路径（否则走代次降级）。

    Returns:
        可用时返回 ``True``，否则返回 ``False``。
    """
    try:
        from src.util.redis_client import get_redis_client

        client = get_redis_client(None)
        for _ in client.scan_iter(match="mcp:tool_catalog_epoch__probe__", count=1):
            break
        return True
    except Exception:  # noqa: BLE001
        return False


def cache_get_tool_catalog(subject_user_id: int, level: int) -> object:
    """读取指定主体与档位的目录缓存分片（与 ``_cache_key`` 口径一致）。

    Args:
        subject_user_id: 执行主体用户 ID。
        level: 目标风险档位序号。

    Returns:
        缓存中存储的目录列表；未命中时返回 ``None``。
    """
    from django.core.cache import cache

    epoch = cat._catalog_epoch()
    candidate = (
        f"{CACHE_PREFIX_MCP_TOOLCATALOG}{epoch}:"
        f"{subject_user_id}:{min(level, _RiskMax.level(_RiskMax.SYSTEM))}"
    )
    return cache.get(candidate)
