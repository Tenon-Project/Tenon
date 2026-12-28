"""site_watch 大屏统计 Hook 测试。

覆盖：站点/故障数聚合、TTL 缓存、仓储异常兜底、on_load 注册契约与
processor 端到端（transform_data → top 值透出）。
"""

from __future__ import annotations

import pytest

from plugins.site_watch.backend import (
    STATUS_DOWN,
    _ScreenStats,
    _apply_screen_stats,
    on_load,
)

on_load_handler = on_load  # lifecycle 装饰器返回原函数，可直接断言/调用


class _FakePage:
    """模拟仓储返回的分页结果。"""

    def __init__(self, total: int, records=()):
        """绑定总数与记录列表。

        Args:
            total: 命中总数。
            records: 当前页记录列表。
        """
        self.total = total
        self.records = list(records)


class _FakeRecord:
    """模拟仓储返回的单条记录。"""

    def __init__(self, record_id: str, fields: dict):
        """绑定记录主键与字段字典。

        Args:
            record_id: 记录主键。
            fields: 字段字典。
        """
        self.key = type("Key", (), {"id": record_id})()
        self.fields = fields


class _DictRepository:
    """按字段等值过滤的最小仓储；支持 list 与 count 两种端口形态。"""

    def __init__(self, records: list[dict]):
        """绑定记录集合并初始化调用计数。

        Args:
            records: 记录字段字典列表。
        """
        self.records = records
        self.list_calls = 0
        self.count_calls = 0
        self.fail_list = False

    def _match(self, record: dict, filters) -> bool:
        """判断记录是否满足全部等值过滤条件。

        Args:
            record: 记录字段字典。
            filters: 过滤条件序列，仅支持 ``eq``。

        Returns:
            全部条件满足返回 True，否则 False。
        """
        for item in filters:
            field, op, value = item
            if op != "eq" or record.get(field) != value:
                return False
        return True

    def list(self, query):
        """按过滤条件返回列表结果并累加调用次数。

        Args:
            query: 数据查询对象。

        Returns:
            含命中总数与当前页记录的分页结果。

        Raises:
            RuntimeError: 置位 ``fail_list`` 时模拟仓储不可用。
        """
        self.list_calls += 1
        if self.fail_list:
            raise RuntimeError("repository unavailable")
        filters = tuple(query.filters)
        matched = [
            _FakeRecord(str(i), record)
            for i, record in enumerate(self.records)
            if self._match(record, filters)
        ]
        return _FakePage(total=len(matched), records=matched[: query.page_size])

    def count(self, query):
        """按过滤条件返回命中总数并累加调用次数。

        Args:
            query: 数据查询对象。

        Returns:
            命中总数。

        Raises:
            RuntimeError: 置位 ``fail_list`` 时模拟仓储不可用。
        """
        self.count_calls += 1
        if self.fail_list:
            raise RuntimeError("repository unavailable")
        return self.list(query).total


class _FakeData:
    """按模型名分发仓储的最小数据层。"""

    def __init__(self, repositories: dict):
        """绑定模型名到仓储的映射。

        Args:
            repositories: 模型名到伪仓储的映射。
        """
        self._repositories = repositories

    def repository(self, name: str):
        """按模型名返回伪仓储。

        Args:
            name: 模型名。

        Returns:
            对应的伪仓储；未登记时返回 None。
        """
        return self._repositories.get(name)


class _FakeWorkers:
    """记录处理器注册的伪 workers 端口。"""

    def __init__(self):
        """初始化空的注册表。"""
        self.registered: dict = {}

    def register_handler(self, name, handler):
        """登记任务类型到处理器的映射。

        Args:
            name: 任务类型。
            handler: 任务处理器。
        """
        self.registered[name] = handler


class _FakeContext:
    """Screen hook 测试的最小上下文：数据端口 + workers + hook 收集器。"""

    def __init__(self, repositories: dict):
        """构造带数据层、workers 与 hook 收集列表的上下文。

        Args:
            repositories: 模型名到伪仓储的映射。
        """
        self.data = _FakeData(repositories)
        self.workers = _FakeWorkers()
        self.worker_errors: list = []
        self.screen_hooks: list[tuple[str, object]] = []

    def register_screen_hook(self, hook_type, config):
        """登记大屏 Hook，未知类型视为越权。

        Args:
            hook_type: Hook 类型，仅允许 transform_data / inject_panel / inject_stat。
            config: Hook 配置或回调。

        Raises:
            PermissionError: hook_type 不在允许集合内。
        """
        if hook_type not in {"transform_data", "inject_panel", "inject_stat"}:
            raise PermissionError(f"未知 Hook 类型: {hook_type}")
        self.screen_hooks.append((hook_type, config))


def _context():
    """构造含两个站点与四个端点的测试上下文。

    Returns:
        预置站点与端点伪仓储的上下文。
    """
    sites = [
        {"id": "s1", "name": "官网", "active": True},
        {"id": "s2", "name": "API", "active": True},
    ]
    endpoints = [
        # site s1：一个 down（计入故障），一个 up
        {"id": "e1", "site_id": "s1", "name": "首页", "status": STATUS_DOWN, "active": True},
        {"id": "e2", "site_id": "s1", "name": "登录", "status": "up", "active": True},
        # site s2：一个 down 但已停用（不计入故障）
        {"id": "e3", "site_id": "s2", "name": "旧接口", "status": STATUS_DOWN, "active": False},
        # 故障但状态为 pending 恢复中（不计入）
        {"id": "e4", "site_id": "s2", "name": "支付", "status": "pending", "active": True},
    ]
    return _FakeContext({
        "Site": _DictRepository(sites),
        "Endpoint": _DictRepository(endpoints),
    })


def test_stats_fetch_counts_sites_and_open_incidents():
    """统计须给出站点总数与进行中的故障数（停用或恢复中的端点不计入）。"""
    ctx = _context()
    stats = _ScreenStats(ctx=ctx)
    assert stats.fetch() == (2, 1)


def test_stats_fetch_caches_within_ttl(monkeypatch):
    """TTL 内重复统计必须命中缓存，不再查仓储。"""
    ctx = _context()
    stats = _ScreenStats(ctx=ctx)
    stats.fetch()
    site_repo = ctx.data.repository("Site")
    endpoint_repo = ctx.data.repository("Endpoint")
    first = (site_repo.count_calls, site_repo.list_calls, endpoint_repo.count_calls)
    assert stats.fetch() == (2, 1)  # TTL 内命中缓存
    second = (site_repo.count_calls, site_repo.list_calls, endpoint_repo.count_calls)
    assert first == second  # 缓存命中未再查仓储


def test_stats_fetch_falls_back_to_zero_on_repository_outage():
    """仓储不可用时统计回落为 0，不得向上抛异常拖垮大屏。"""
    ctx = _context()
    ctx.data.repository("Site").fail_list = True
    ctx.data.repository("Endpoint").fail_list = True
    stats = _ScreenStats(ctx=ctx)
    assert stats.fetch() == (0, 0)


def test_apply_screen_stats_writes_top_values():
    """注入统计须写入 top 段，且保留宿主已有的同段字段。"""
    ctx = _context()
    holder = _ScreenStats(ctx=ctx)
    screen_data = {"top": {"total_count": 9}, "body": {}}
    result = _apply_screen_stats(screen_data, holder)
    assert result["top"]["monitor_site_count"] == 2
    assert result["top"]["open_incident_count"] == 1
    assert result["top"]["total_count"] == 9  # 不破坏宿主既有 top 键


def test_apply_screen_stats_does_not_override_existing_values():
    """top 段已有同名键时不得覆盖宿主取值。"""
    ctx = _context()
    holder = _ScreenStats(ctx=ctx)
    screen_data = {"top": {"monitor_site_count": 99, "open_incident_count": 7}}
    result = _apply_screen_stats(screen_data, holder)
    assert result["top"]["monitor_site_count"] == 99
    assert result["top"]["open_incident_count"] == 7


def test_apply_screen_stats_is_safe_for_non_dict_payload():
    """大屏载荷不是字典时必须原样返回，不得抛错。"""
    holder = _ScreenStats(ctx=_context())
    assert _apply_screen_stats(None, holder) is None
    sentinel = _apply_screen_stats([1, 2], holder)
    assert sentinel == [1, 2]


def test_on_load_registers_probe_worker_and_screen_hook():
    """加载须同时注册周期 Worker 处理器与 transform_data 大屏 Hook。"""
    ctx = _context()
    on_load_handler(ctx)
    # 周期 worker 保留既有契约
    assert any(name.startswith("site_watch") for name in ctx.workers.registered)
    # transform_data hook 已注册
    types = [item[0] for item in ctx.screen_hooks]
    assert "transform_data" in types
    transform = dict((t, config) for t, config in ctx.screen_hooks)["transform_data"]
    assert transform({"top": {}})["top"]["open_incident_count"] == 1


def test_host_processor_pipeline_injects_site_watch_values():
    """宿主 processor 端到端：注册 hook 后 transform_data 链把统计写进 top。"""
    from src.apps.screen.hooks.processor import process_screen_data
    from src.apps.screen.hooks.registry import ScreenHookRegistry

    registry = ScreenHookRegistry()
    registry.clear()
    try:
        ctx = _context()
        on_load_handler(ctx)
        transform = dict((t, config) for t, config in ctx.screen_hooks)["transform_data"]
        registry.register_hook("site_watch", "transform_data", transform)
        result = process_screen_data({"top": {"total_count": 1}, "body": {}, "time": ""})
        assert result["top"]["monitor_site_count"] == 2
        assert result["top"]["open_incident_count"] == 1
        assert result["top"]["total_count"] == 1
    finally:
        registry.clear()
