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


def test_sites_batch_matches_individual_queries_and_bounds_large_site():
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
