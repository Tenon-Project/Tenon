"""插件 Guard 契约注册与执行桥测试。"""
from __future__ import annotations

import json

import pytest

from src.apps.core.guard.contracts import (
    ActorKind,
    ExecuteContext,
    GuardActor,
    Risk,
    ScopeRef,
)
from src.apps.core.guard.registry import build_registry
from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context
from src.apps.plugin.guard_registration import (
    register_plugin_guard,
    unregister_plugin_guard,
)
from src.plugin_sdk import guard as guard_sdk


def _manifest(kind_id: str = "power_control") -> dict[str, object]:
    """构造带最小 guard 声明的插件清单。"""
    return {
        "api_version": 2,
        "guard": {
            "kinds": [
                {
                    "id": kind_id,
                    "label": {"zh-CN": "供电控制", "en": "Power control"},
                    "payload_schema": "contracts/power.json",
                    "base_risk": "high",
                    "scope_kind": "site",
                    "grant_match_fields": ["device_id"],
                    "assessors": ["power_window"],
                }
            ],
            "scopes": [{"kind": "site"}],
            "reviewer_sources": [
                {"id": "oncall", "label": {"zh-CN": "值班人"}}
            ],
            "assessors": [
                {"id": "power_window", "applies_to": "own"}
            ],
            "event_subscriptions": ["guard.decided"],
        },
    }


def _write_schema(plugin_dir) -> None:
    """写入合法 JSON Schema。"""
    contracts = plugin_dir / "contracts"
    contracts.mkdir(parents=True)
    (contracts / "power.json").write_text(
        json.dumps(
            {
                "type": "object",
                "required": ["device_id"],
                "properties": {"device_id": {"type": "string"}},
                "additionalProperties": False,
            }
        ),
        encoding="utf-8",
    )


@pytest.fixture
def registered_plugin(monkeypatch, tmp_path):
    """在插件上下文中注册一组处理函数并返回上下文。"""
    plugin_dir = tmp_path / "demo"
    plugin_dir.mkdir()
    _write_schema(plugin_dir)
    token = enter_plugin_context("demo", [], str(plugin_dir), True)
    try:
        @guard_sdk.summary("power_control")
        def summarize(payload):
            """生成审批摘要文案。"""
            return f"控制设备 {payload['device_id']}"

        @guard_sdk.executor("power_control")
        def execute(context):
            """执行供电控制并返回成功结果。"""
            return guard_sdk.ExecuteResult(
                ok=True,
                status="done",
                detail={"device": context.payload["device_id"]},
            )

        @guard_sdk.on_event("guard.decided")
        def on_decided(event):
            """响应审批决定事件。"""
            return event["status"]

        @guard_sdk.scope_reviewers("site")
        def reviewers(scope):
            """提供站点作用域的审批人。"""
            return [11, 12]

        @guard_sdk.reviewer_source("oncall")
        def oncall(scope, context):
            """提供值班人来源的候选审批人。"""
            return [13]

        @guard_sdk.assessor("power_window")
        def assess(kind_id, payload):
            """评估负载窗口风险。"""
            return guard_sdk.RiskFinding(risk=3, code="peak", message="peak load")
    finally:
        exit_plugin_context(token)
    monkeypatch.setattr(
        "src.apps.plugin.guard_registration.PluginSandbox.execute_safe",
        lambda self, plugin_id, func, *args, **kwargs: func(*args),
    )
    yield plugin_dir
    unregister_plugin_guard("demo")


def test_register_projects_kind_and_executes_in_plugin_bridge(registered_plugin) -> None:
    """插件自有类型的投影、摘要与执行结果都走插件处理函数。"""
    registry = build_registry([])
    register_plugin_guard(
        "demo",
        _manifest(),
        plugin_dir=str(registered_plugin),
        permissions=(),
        sandbox_disabled=True,
        registry=registry,
    )
    kind = registry.get_kind("plugin:demo/power_control")
    assert kind.base_risk == Risk.HIGH
    assert kind.grant_match_fields == ("device_id",)
    handlers = registry.handlers_for(kind)
    assert handlers.summary({"device_id": "dev-1"}) == "控制设备 dev-1"
    result = handlers.execute(
        ExecuteContext(
            guard_id="g-1",
            revision=1,
            kind_id=kind.id,
            payload={"device_id": "dev-1"},
            payload_hash="a" * 64,
            actor=GuardActor(kind=ActorKind.USER, user_id=7),
            approved_by=(7,),
            idempotency_key="g-1:1",
        )
    )
    assert result.ok is True
    assert result.detail == {"device": "dev-1"}
    scope = ScopeRef(kind="plugin:demo/site", id="1")
    assert registry.reviewers_for_scope(scope) == frozenset({11, 12})
    assert registry.resolve_reviewer_source("plugin:demo/oncall", scope) == frozenset({13})
    assert kind.assessors == ("plugin:demo/power_window",)
    finding = registry.risk_assessors["plugin:demo/power_window"].assessor(
        kind, {"device_id": "dev-1"}
    )
    assert finding is not None
    assert finding.risk == Risk.HIGH
    assert finding.categories == ("peak",)
    from src.apps.core.guard.services.entry import GuardEntry

    GuardEntry._validate_payload(kind, {"device_id": "dev-1"})
    with pytest.raises(ValueError, match="schema"):
        GuardEntry._validate_payload(kind, {"device_id": 3})


def test_register_fails_closed_when_executor_missing(registered_plugin) -> None:
    """声明异步 kind 但没有 executor 时加载失败且不残留注册。"""
    registry = build_registry([])
    manifest = {
        "api_version": 2,
        "guard": {
            "kinds": [
                {
                    "id": "missing_executor",
                    "label": {"zh-CN": "缺失执行器"},
                    "payload_schema": "contracts/power.json",
                    "base_risk": "medium",
                    "scope_kind": "system",
                }
            ]
        },
    }
    token = enter_plugin_context("demo", [], str(registered_plugin), True)
    try:
        @guard_sdk.summary("missing_executor")
        def summarize_missing(payload):
            """仅提供摘要、故意缺失执行器的处理器。"""
            return "缺失执行器"
    finally:
        exit_plugin_context(token)
    with pytest.raises(ValueError, match="execute"):
        register_plugin_guard(
            "demo",
            manifest,
            plugin_dir=str(registered_plugin),
            permissions=(),
            sandbox_disabled=True,
            registry=registry,
        )
    assert "plugin:demo/missing_executor" not in registry.kinds


def test_unregister_removes_kind_and_sdk_handlers(registered_plugin) -> None:
    """卸载后 kind、扩展与 SDK 登记全部清理。"""
    registry = build_registry([])
    register_plugin_guard(
        "demo",
        _manifest(),
        plugin_dir=str(registered_plugin),
        permissions=(),
        sandbox_disabled=True,
        registry=registry,
    )
    assert "plugin:demo/power_control" in registry.kinds
    removed = unregister_plugin_guard("demo", registry=registry)
    assert removed == 4
    assert "plugin:demo/power_control" not in registry.kinds
    assert "plugin:demo/site" not in registry.scope_providers
    assert "plugin:demo/oncall" not in registry.reviewer_sources
    assert "plugin:demo/power_window" not in registry.risk_assessors
    assert guard_sdk.registered_handlers("demo") == {}


def test_register_rejects_external_schema_refs(registered_plugin) -> None:
    """插件 schema 的外部 $ref/$id 会在加载阶段被拒绝。"""
    schema_path = registered_plugin / "contracts" / "power.json"
    schema_path.write_text(
        json.dumps({"$ref": "http://169.254.169.254/latest/meta-data"}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="\\$ref"):
        register_plugin_guard(
            "demo",
            _manifest(),
            plugin_dir=str(registered_plugin),
            permissions=(),
            sandbox_disabled=True,
            registry=build_registry([]),
        )
