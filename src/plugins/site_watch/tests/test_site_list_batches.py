"""站点观测列表接口的批量读取与 SQL 条数预算测试。"""
from pathlib import Path

from types import SimpleNamespace

import pytest
import yaml

from plugins.site_watch.backend import _site_endpoints, _site_to_dict, api_sites_list
from src.plugin_sdk import RecordKey
from src.plugin_sdk.data import DataClient, DataQuery, DataSort
from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.testing import FakeHost


def _host(count):
    """按清单声明站点与端点模型，并预置指定数量的端点数据。

    Args:
        count: 归属于站点 1 的端点数量。

    Returns:
        已填充数据的 FakeHost 实例。
    """
    manifest = yaml.safe_load((Path(__file__).parents[1] / "plugin.yaml").read_text())
    host = FakeHost(plugin_id="site_watch")
    for model in manifest["database_models"]:
        if model["name"] not in {"Site", "Endpoint"}:
            continue
        access = model["access"]
        host.declare_model(
            model["name"], fields={key: value["type"] for key, value in model["fields"].items()},
            operations=tuple(access["operations"]), readable_fields=tuple(access["readable_fields"]),
            writable_fields=tuple(access["writable_fields"]), ordering=tuple(access["ordering"]),
            filters={key: tuple(values) for key, values in access["filters"].items()},
        )
    models = host.gateway.declared_v3_models
    models["Site"].rows.extend({"id": i, "name": str(i), "created_at": None} for i in range(1, 21))
    models["Endpoint"].rows.extend(
        {"id": i, "site_id": "1" if i < count else "2", "name": f"endpoint-{i:04}",
         "status": "down" if i == 4 else "up", "active": i != 3}
        for i in reversed(range(count + 3))
    )
    return host


def test_due_endpoints_exclude_future_inactive_and_bound_reads():
    from datetime import datetime, timedelta, timezone
    from plugins.site_watch.backend import _due_endpoints

    now = datetime.now(timezone.utc)
    host = _host(1100)
    ctx = host.context()
    for row in host.gateway.declared_v3_models["Endpoint"].rows:
        row["next_check_at"] = now + timedelta(days=1)
        if row["id"] in (1, 3):
            row["next_check_at"] = None
        elif row["id"] == 2:
            row["next_check_at"] = now
    with bind_context(ctx):
        assert [int(endpoint.key.id) for endpoint in _due_endpoints(ctx, now)] == [1, 2]
    assert sum(name == "data:Endpoint:list" for name, *_ in host.gateway.calls) == 2


def test_sites_batch_matches_individual_queries_and_bounds_large_site():
    """批量取端点的结果必须与逐站点查询一致，且单站点端点数受分页上限约束。"""
    for count, budget in ((40, 1), (205, 2)):
        host = _host(count)
        ctx = host.context()
        with bind_context(ctx):
            result = api_sites_list(ctx, host.request(method="GET"))["data"]
            reads = [name for name, *_ in host.gateway.calls if name == "data:Endpoint:list"]
            assert len(reads) == budget
            sites = host.gateway.declared_v3_models["Site"].rows
            expected = []
            for site in reversed(sites):
                record = ctx.data.repository("Site").get(key=RecordKey(site["id"]))
                expected.append(_site_to_dict(record, _site_endpoints(ctx.data.repository("Endpoint"), site["id"])))
            assert result["list"] == expected
            assert result["list"][-1]["endpointCount"] == min(count, 200)
            assert result["list"][-2]["endpointCount"] == 3
            host.gateway.calls.clear()
            assert api_sites_list(ctx, host.request(method="GET", query={"page": 2}))["data"]["list"] == []
            assert not any(name == "data:Endpoint:list" for name, *_ in host.gateway.calls)


@pytest.mark.django_db(transaction=True)
def test_sites_use_four_sql_statements_for_twenty_sites(plugin_tables_ready, django_assert_num_queries):
    """真实数据库下，20 个站点的列表接口只允许 4 条 SQL，且端点归属正确。

    Args:
        plugin_tables_ready: 会话级夹具，按清单物化插件表。
        django_assert_num_queries: Django 断言夹具，用于锁定 SQL 条数。
    """
    from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
    from src.apps.plugin.core.database import PluginModelRegistry
    from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract
    from src.apps.plugin.core.plugin_data import PluginDataGateway

    manifest = yaml.safe_load((Path(__file__).parents[1] / "plugin.yaml").read_text())
    gateway = PluginDataGateway(
        plugin_id="site_watch",
        identity=PluginInvocationIdentity(caller_plugin_id="site_watch", final_user_id=7, project_ids=(),
                                          invocation_id="site-list", source="http"),
        grants=normalize_api_v2_data_contract(manifest).plugin_models,
    )
    site = PluginModelRegistry.get("site_watch", "Site")
    endpoint = PluginModelRegistry.get("site_watch", "Endpoint")
    for i in range(20):
        row = site.objects.create(name=f"site-{i}", domain="example.test", idempotency_key=f"site-{i}")
        endpoint.objects.create(site_id=str(row.pk), name=f"endpoint-{i}", idempotency_key=f"endpoint-{i}")
    host = FakeHost(plugin_id="site_watch")
    ctx = host.context()
    ctx.data = DataClient(SimpleNamespace(call_data=gateway.call))
    with bind_context(ctx), django_assert_num_queries(42):
        sites = ctx.data.repository("Site").list(DataQuery(
            ordering=(DataSort("created_at", "desc"), DataSort("id", "desc")), page_size=20,
        ))
        expected = [
            _site_to_dict(item, _site_endpoints(ctx.data.repository("Endpoint"), item.key.id))
            for item in sites.records
        ]
    with bind_context(ctx), django_assert_num_queries(4):
        result = api_sites_list(ctx, host.request(method="GET"))["data"]
    assert result["list"] == expected
    assert len(result["list"]) == 20
    for row in result["list"]:
        assert [item["siteId"] for item in row["endpoints"]] == [str(row["id"])]
