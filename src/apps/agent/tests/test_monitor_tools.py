"""监控域工具测试。

核心验证原实现的一个真实语义缺陷：`get_monitoring_data` 把 Redis 里的
**当前值**同时填进 current/average/max/min，并给出只有 `now` 一个点的
`data` 数组。调用方和 LLM 会以为拿到了时间序列，实际只是瞬时值重复四遍。
这里断言两条路径语义分明：`node_usage` 明确是瞬时值，`node_metrics` 走
TDengine 拿真实历史。
"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async

from src.apps.agent.tools import monitor_data
from src.apps.agent.tools.base import ToolContext, ToolOutcome
from src.apps.agent.tools.gate import execute_tool
from src.apps.agent.tools.monitor import MONITOR_TOOLS


@pytest.fixture
def node(db):
    """一个在线节点。"""
    from src.apps.node_manager.models import Node, Node_BaseInfo

    created = Node.objects.create(
        name="monitor-node", description="", token_hash="mh", token_salt="ms",
    )
    Node_BaseInfo.objects.create(node=created, online=True, system="linux", hostname="mhost")
    return created


@pytest.fixture
def superuser(db):
    """超级管理员。"""
    from src.apps.user_manager.models import User
    from src.tests.security.fixtures import make_user_super_admin

    user = User.objects.create(
        userName="agent_monitor_root", password="x", passwordSalt="salt-monitor-root",
    )
    make_user_super_admin(user)
    return user


def test_current_usage_is_marked_as_cache(node, superuser):
    """瞬时值必须显式标 `redis_cache`，不能被当成历史序列。"""
    payload = monitor_data.current_usage(superuser, str(node.uuid))

    assert payload["source"] == "redis_cache"
    assert set(payload) == {"node_uuid", "cpu", "memory", "disk", "online", "source"}
    # 没有 data / average / max —— 瞬时值不该伪装成序列。
    assert "data" not in payload
    assert "average" not in payload


def test_query_metric_rejects_unknown_metric(node, superuser):
    """不支持的指标明确拒绝，不静默回退到 cpu。"""
    with pytest.raises(ValueError, match="不支持的指标"):
        monitor_data.query_metric(superuser, str(node.uuid), metric="gpu_temp")


def test_query_metric_rejects_unknown_range(node, superuser):
    """不支持的时间范围明确拒绝。"""
    with pytest.raises(ValueError, match="不支持的时间范围"):
        monitor_data.query_metric(superuser, str(node.uuid), time_range="30d")


def test_query_metric_rejects_invisible_node(superuser):
    """不可见节点直接拒绝，不去查时序库。"""
    with pytest.raises(PermissionError):
        monitor_data.query_metric(superuser, "00000000-0000-0000-0000-000000000000")


def test_query_metric_reports_tdengine_unavailable(node, superuser, monkeypatch):
    """时序库不可用时如实告知，不编造数据。"""
    from src.apps.tdengine.query import TDengineQuery

    def boom(*args, **kwargs):
        raise RuntimeError("tdengine down")

    monkeypatch.setattr(TDengineQuery, "query_node_usage", staticmethod(boom))

    result = monitor_data.query_metric(superuser, str(node.uuid), metric="cpu")

    assert result.source == "unavailable"
    assert result.points == []
    payload = result.as_payload()
    assert payload["current"] is None
    assert "时序数据库不可用" in payload["message"]


def test_query_metric_returns_real_history(node, superuser, monkeypatch):
    """有历史数据时统计值由真实采样点算出。"""
    from src.apps.tdengine.query import TDengineQuery

    rows = [
        {"ts": 1, "timestamp": "t1", "cpu_usage": 10},
        {"ts": 2, "timestamp": "t2", "cpu_usage": 40},
        {"ts": 3, "timestamp": "t3", "cpu_usage": 25},
    ]
    monkeypatch.setattr(
        TDengineQuery, "query_node_usage",
        staticmethod(lambda *args, **kwargs: _resolved(rows)),
    )

    result = monitor_data.query_metric(superuser, str(node.uuid), metric="cpu")
    payload = result.as_payload()

    assert result.source == "tdengine"
    assert payload["samples"] == 3
    assert payload["current"] == 25
    assert payload["max"] == 40
    assert payload["min"] == 10
    assert payload["average"] == 25.0


def test_empty_history_reports_none_not_zero(node, superuser, monkeypatch):
    """没有数据时统计值为 None，不能是 0。

    0 会被 LLM 与用户读成"负载为零"，而实际含义是"没采到数据"。
    """
    from src.apps.tdengine.query import TDengineQuery

    monkeypatch.setattr(
        TDengineQuery, "query_node_usage",
        staticmethod(lambda *args, **kwargs: _resolved([])),
    )

    payload = monitor_data.query_metric(superuser, str(node.uuid)).as_payload()

    assert payload["current"] is None
    assert payload["average"] is None
    assert payload["samples"] == 0


def test_disk_io_returns_read_and_write(node, superuser, monkeypatch):
    """磁盘 IO 指标返回读写两个字段，不是单个 value。"""
    from src.apps.tdengine.query import TDengineQuery

    rows = [{"ts": 1, "timestamp": "t1", "disk_io_read": 100, "disk_io_write": 200}]
    monkeypatch.setattr(
        TDengineQuery, "query_node_usage",
        staticmethod(lambda *args, **kwargs: _resolved(rows)),
    )

    payload = monitor_data.query_metric(
        superuser, str(node.uuid), metric="disk",
    ).as_payload()

    assert payload["data"][0]["read"] == 100
    assert payload["data"][0]["write"] == 200
    assert "value" not in payload["data"][0]


def test_downsampling_keeps_size_bounded(monkeypatch):
    """采样点数超上限时被抽稀，避免一次拉几万行塞给 LLM。"""
    rows = [
        {"ts": index, "timestamp": f"t{index}", "cpu_usage": index % 100}
        for index in range(1000)
    ]

    sampled = monitor_data._downsample(rows, limit=50)

    assert len(sampled) == 50
    # 抽稀后仍是原序列的子序列（按时间升序）。
    assert sampled[0] is rows[0]
    assert [row["ts"] for row in sampled] == sorted(row["ts"] for row in sampled)


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_node_usage_tool_returns_cache_source(node, superuser):
    """工具层返回的瞬时值带 `redis_cache` 标记。"""
    spec = next(item for item in MONITOR_TOOLS if item.name == "node_usage")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid)},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.SUCCESS
    assert result.payload["source"] == "redis_cache"


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_monitor_tool_denied_for_invisible_node(node):
    """普通用户没有分组权限时，监控工具也拿不到数据。"""
    from src.apps.user_manager.models import User

    ordinary = await sync_to_async(User.objects.create)(
        userName="agent_monitor_plain", password="x", passwordSalt="salt-monitor-plain",
    )
    spec = next(item for item in MONITOR_TOOLS if item.name == "node_usage")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid)},
        ToolContext(user=ordinary, user_id=int(ordinary.pk)),
    )

    assert result.outcome is ToolOutcome.DENIED


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_metrics_tool_missing_uuid_is_rejected(node, superuser):
    """缺少 node_uuid 时明确报错，不静默查空。"""
    spec = next(item for item in MONITOR_TOOLS if item.name == "node_metrics")

    result = await execute_tool(
        spec, {}, ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.FAILED
    assert "node_uuid" in str(result.payload["error"])


async def _resolved(value):
    """把同步返回值包成协程结果（供 monkeypatch 假的 async 查询用）。

    Parameters
    ----------
    value:
        要返回的值。

    Returns
    -------
        协程对象。
    """
    return value