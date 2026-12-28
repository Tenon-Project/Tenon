"""流授权策略编译器测试：类型化路由、绑定模式、歧义拒绝与生效校验。"""
import pytest
from src.apps.plugin.core.realtime_stream_policy import compile_stream_policies, StreamPolicyError

PLUGIN = "sample-stream"
OWNER = "sample-runtime"
API = "sample.read.authorized"
UID = "123e4567-e89b-12d3-a456-426614174000"

def compile_rules(rules):
    """以示例插件、API 与租约所有者允许集编译规则。"""
    return compile_stream_policies(PLUGIN, rules, allowed_api_names=frozenset({API}),
                                   allowed_lease_owners=frozenset({OWNER}))

def test_exact_typed_route_and_binding_rules():
    """验证 UUID/正整数类型化路由解析与三种绑定模式的匹配边界。"""
    policies = compile_rules([
        {"path": "jobs/<uuid:job_id>/telemetry", "api": API,
         "binding": "optional", "lease_owner": OWNER},
        {"path": "jobs/<uuid:job_id>/all", "api": API,
         "binding": "bound_only", "lease_owner": OWNER},
        {"path": "users/<positive_int:user_id>/items", "api": API},
        {"path": "admin/panel/telemetry", "host_superuser": True},
    ])
    match = policies.resolve(f"jobs/{UID}/telemetry", has_binding=True)
    assert match.plugin_id == PLUGIN and match.api_name == API
    assert dict(match.api_kwargs) == {"job_id": UID}
    assert match.lease_owner_plugin_id == OWNER
    assert policies.resolve(f"jobs/{UID}/telemetry").lease_owner_plugin_id is None
    assert policies.resolve(f"jobs/{UID}/all") is None
    assert policies.resolve(f"jobs/{UID}/all", has_binding=True).lease_owner_plugin_id == OWNER
    assert dict(policies.resolve("users/7/items").api_kwargs) == {"user_id": 7}
    assert policies.resolve("admin/panel/telemetry").host_superuser
    for bad in [f"jobs/{UID.upper()}/telemetry", f"jobs/{UID}/telemetry/extra",
                "users/01/items", "users/0/items", "users/9223372036854775808/items"]:
        assert policies.resolve(bad) is None
        with pytest.raises(StreamPolicyError):
            policies.resolve(bad, has_binding=True)
    with pytest.raises(StreamPolicyError):
        policies.resolve("admin/panel/telemetry", has_binding=True)
    with pytest.raises(StreamPolicyError):
        policies.resolve("users/7/items", has_binding=True)

@pytest.mark.parametrize("bad", [
    {"path":"jobs/(.*)", "api": API},
    {"path":"jobs/<uuid:id>/<uuid:id>", "api": API},
    {"path":"jobs/<other:id>", "api": API},
    {"path":"jobs/<uuid:id>", "host_superuser": True},
    {"path":"jobs/item", "api": API, "host_superuser": True},
    {"path":"jobs/item", "api": "foreign.api"},
    {"path":"jobs/item", "api": API, "binding": "optional", "lease_owner": "foreign-plugin"},
    {"path":"jobs/item", "api": API, "binding": "optional"},
    {"path":"jobs/item", "api": API, "lease_owner": OWNER},
    {"path":"jobs/item", "host_superuser": "true"},
    {"path":"jobs/item", "api": API, "unknown": True},
    {"path":"jobs/item"},
])
def test_invalid_policy_never_partially_compiles(bad):
    """验证任一非法声明导致整体编译失败，不产生部分生效结果。"""
    with pytest.raises(StreamPolicyError):
        compile_rules([{"path":"safe/item", "api": API}, bad])

def test_overlapping_literals_and_parameters_are_rejected():
    """验证字面量与参数片段存在重叠歧义的路由组合被拒绝。"""
    for paths in [("jobs/<uuid:id>", f"jobs/{UID}"),
                  ("users/<positive_int:id>", "users/7"),
                  ("jobs/<uuid:id>", "jobs/<uuid:other>")]:
        with pytest.raises(StreamPolicyError):
            compile_rules([{"path": p, "api": API} for p in paths])

def test_uuid_and_integer_routes_are_disjoint():
    """验证 UUID 与正整数参数路由互不干扰、各自正确解析。"""
    policies = compile_rules([{"path":"items/<uuid:id>", "api": API},
                              {"path":"items/<positive_int:id>", "api": API}])
    assert dict(policies.resolve("items/7").api_kwargs) == {"id": 7}
    assert dict(policies.resolve(f"items/{UID}").api_kwargs) == {"id": UID}


def test_effective_policy_demands_exact_registered_api_publish_and_peer_grant():
    """验证生效策略要求精确已注册 API、实时发布权限与对端精确授权。"""
    from src.apps.plugin.core.realtime_stream_policy import compile_effective_stream_policies
    manifest = {"stream_authorization": [{"path":"jobs/<uuid:id>", "api":API,
                                          "binding":"optional", "lease_owner":OWNER}],
                "plugin_apis":[{"name":API}]}
    permissions = frozenset({"plugin.realtime.publish","plugin.api",f"plugin.api:{OWNER}.lease.read"})
    match = compile_effective_stream_policies(PLUGIN, manifest,
        effective_permissions=permissions, registered_api_names=frozenset({API})).resolve(f"jobs/{UID}",has_binding=True)
    assert match.lease_owner_plugin_id == OWNER
    for missing in ["plugin.realtime.publish","plugin.api",f"plugin.api:{OWNER}.lease.read"]:
        with pytest.raises(StreamPolicyError):
            compile_effective_stream_policies(PLUGIN, manifest,
                effective_permissions=permissions-{missing}, registered_api_names=frozenset({API}))
    with pytest.raises(StreamPolicyError):
        compile_effective_stream_policies(PLUGIN, manifest,
            effective_permissions=frozenset({"plugin.realtime.publish","plugin.api",f"plugin.api:{OWNER}.*"}),
            registered_api_names=frozenset({API}))
    with pytest.raises(StreamPolicyError):
        compile_effective_stream_policies(PLUGIN, manifest,
            effective_permissions=permissions, registered_api_names=frozenset())
    with pytest.raises(StreamPolicyError):
        compile_effective_stream_policies(PLUGIN, {**manifest,"plugin_apis":[]},
            effective_permissions=permissions, registered_api_names=frozenset({API}))
