"""节点维护回传 schema 必须能处理 updates 字段。

历史缺陷：``_validate_maintenance_result`` 对 ``updates[].id`` 调
``re.fullmatch``，但模块从未 ``import re``。节点一旦在维护结果里上报
``updates``，校验整段抛 ``NameError``——上报被判失败而非「字段非法」。
"""
from __future__ import annotations

import pytest

pytestmark = pytest.mark.unit


def _valid_result(**overrides) -> dict:
    """构造一份合法的节点维护结果载荷，可按字段覆盖。"""
    payload = {
        "request_id": "3f1c2a9e-6b2d-4a1b-9c8e-5d7f0a1b2c3d",
        "status": "succeeded",
        "error_code": "",
        "error_message": "",
        "exit_code": 0,
        "reboot_required": False,
        "result": {
            "status": "succeeded",
            "result_code": 0,
            "updates": [
                {
                    "id": "KB5034441",
                    "title": "Security Update",
                    "kb": ["KB5034441"],
                    "categories": ["Security"],
                    "size_bytes": 1024,
                    "reboot_required": False,
                },
            ],
            "packages": [],
        },
    }
    payload.update(overrides)
    return payload


def test_updates_field_is_validated_without_name_error() -> None:
    """含合法 updates 的结果必须通过校验（不能 NameError）。"""
    from src.apps.node_manager.services.maintenance_schemas import parse_system_maintenance_event

    parsed, errors = parse_system_maintenance_event(_valid_result(), result=True)

    assert errors == [], f'合法 updates 被拒: {errors}'
    assert parsed is not None


def test_malformed_update_id_is_reported_as_field_error() -> None:
    """非法 id 应报「字段非法」，而不是抛异常。非法字符会被正则拒绝。"""
    from src.apps.node_manager.services.maintenance_schemas import parse_system_maintenance_event

    payload = _valid_result()
    payload["result"]["updates"][0]["id"] = "bad/id with slash"

    _parsed, errors = parse_system_maintenance_event(payload, result=True)

    assert any("updates" in error for error in errors), f'未报字段非法: {errors}'
