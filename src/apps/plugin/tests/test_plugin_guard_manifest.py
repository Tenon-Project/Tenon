"""插件 guard 声明解析与边界检查测试。"""
from __future__ import annotations

import pytest
import yaml

from src.apps.plugin.core.manifest_v2 import normalize_api_v2_guard_contract


def _manifest(**guard: object) -> dict[str, object]:
    """构造最小 api_version 2 清单。"""
    return {"api_version": 2, "guard": guard}


def _kind(**overrides: object) -> dict[str, object]:
    """构造合法 kind 声明。"""
    data: dict[str, object] = {
        "id": "power_control",
        "label": {"zh-CN": "供电控制", "en": "Power control"},
        "payload_schema": "contracts/power.json",
        "base_risk": "high",
        "scope_kind": "site",
    }
    data.update(overrides)
    return data


def test_valid_guard_contract_is_frozen_and_namespaced() -> None:
    """合法声明返回冻结契约，范围补全为插件命名空间。"""
    contract = normalize_api_v2_guard_contract(
        _manifest(
            kinds=[_kind(grant_match_fields=["action", "device_id"], revisable=True)],
            scopes=[{"kind": "site", "reviewers": "backend.guard:site_reviewers"}],
            reviewer_sources=[
                {"id": "oncall", "label": {"zh-CN": "值班人"}, "resolve": "backend.guard:oncall"}
            ],
            assessors=[
                {"id": "window", "applies_to": "own", "resolve": "backend.guard:window"}
            ],
            approval_backend={"id": "feishu", "resolve": "backend.guard:Feishu"},
            event_subscriptions=["guard.decided"],
        ),
        plugin_id="demo-a",
    )
    kind = contract.kinds[0]
    assert kind.id == "power_control"
    assert kind.scope_kind == "plugin:demo-a/site"
    assert kind.grant_match_fields == ("action", "device_id")
    assert kind.revisable is True
    assert kind.interactive is True and kind.async_capable is True
    assert contract.scopes[0].reviewers == "backend.guard:site_reviewers"
    assert contract.reviewer_sources[0].id == "oncall"
    assert contract.assessors[0].applies_to == "own"
    assert contract.approval_backend is not None
    assert contract.event_subscriptions == ("guard.decided",)


def test_own_full_scope_namespace_is_accepted_but_foreign_is_rejected() -> None:
    """接受本插件全名范围，拒绝其他插件命名空间。"""
    contract = normalize_api_v2_guard_contract(
        _manifest(kinds=[_kind(scope_kind="plugin:demo-a/site")], scopes=[{"kind": "site"}]),
        plugin_id="demo-a",
    )
    assert contract.kinds[0].scope_kind == "plugin:demo-a/site"
    with pytest.raises(ValueError, match="其他插件"):
        normalize_api_v2_guard_contract(
            _manifest(kinds=[_kind(scope_kind="plugin:demo-b/site")]),
            plugin_id="demo-a",
        )


def test_unknown_fields_and_invalid_risk_fail_closed() -> None:
    """未知字段与非法风险失败关闭。"""
    with pytest.raises(ValueError, match="未知字段"):
        normalize_api_v2_guard_contract(_manifest(kinds=[_kind(evil=True)]))
    with pytest.raises(ValueError, match="base_risk"):
        normalize_api_v2_guard_contract(_manifest(kinds=[_kind(base_risk="severe")]))


def test_absolute_and_traversing_paths_are_rejected() -> None:
    """绝对路径、.. 与跨命名空间引用都拒绝。"""
    for overrides in (
        {"payload_schema": "/etc/passwd"},
        {"payload_schema": "../x.json"},
        {"payload_schema": "plugin:other/x.json"},
        {"ui_component": "frontend/../../x.vue"},
        {"ui_component": "other/x.vue"},
    ):
        with pytest.raises(ValueError):
            normalize_api_v2_guard_contract(_manifest(kinds=[_kind(**overrides)]))


def test_event_subscriptions_must_stay_in_guard_namespace() -> None:
    """插件只允许订阅 guard.* 事件。"""
    with pytest.raises(ValueError, match="guard"):
        normalize_api_v2_guard_contract(
            _manifest(event_subscriptions=["plugin:other/event"])
        )


def test_boundary_checker_reports_missing_schema_and_undeclared_scope(tmp_path) -> None:
    """边界检查报告缺失 schema 与未声明的范围。"""
    from src.apps.plugin.core.boundary_policy import find_plugin_guard_contract_violations

    plugin_dir = tmp_path / "plugins" / "demo"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "plugin.yaml").write_text(
        yaml.safe_dump(
            {
                "api_version": 2,
                "guard": {
                    "kinds": [
                        {
                            "id": "power_control",
                            "label": {"zh-CN": "供电控制"},
                            "base_risk": "high",
                            "scope_kind": "site",
                            "payload_schema": "schemas/missing.json",
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    tokens = {item.token for item in find_plugin_guard_contract_violations(tmp_path)}
    assert "guard.kind.schema_missing:schemas/missing.json" in tokens
    assert "guard.scope.undeclared:plugin:demo/site" in tokens
