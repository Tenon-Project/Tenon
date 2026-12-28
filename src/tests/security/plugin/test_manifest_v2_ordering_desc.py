"""插件数据契约中 ``ordering`` 的降序前缀语义。

Django 的排序声明用 ``-field`` 表示降序。插件模型声明复用同一套语义，
若契约校验把 ``-`` 当成非法标识符，任何需要降序排序的插件模型都会在加载
时直接失败（真实案例：CodeCommit 按 ``-committed_at`` 排序）。
"""
from __future__ import annotations

from typing import Any

import pytest

from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract


def _manifest(ordering: list[str]) -> dict[str, Any]:
    """构造带指定排序声明的单模型 manifest。"""
    return {
        "api_version": 2,
        "database_models": [
            {
                "name": "CodeCommit",
                "table": "training_code_commit",
                "fields": {
                    "committed_at": {"type": "datetime"},
                    "branch_name": {"type": "str", "max_length": 200},
                },
                "access": {
                    "operations": ["get", "list"],
                    "readable_fields": ["id", "committed_at", "branch_name"],
                    "writable_fields": [],
                    "filters": {},
                    "ordering": ordering,
                    "scope": {"kind": "plugin"},
                },
                "relations": [],
            }
        ],
    }


def test_descending_prefix_is_accepted_and_preserved() -> None:
    """降序前缀必须被接受，并在契约中原样保留。"""
    contract = normalize_api_v2_data_contract(_manifest(["-committed_at", "branch_name"]))
    assert contract.plugin_models[0].ordering == ("-committed_at", "branch_name")


def test_descending_prefix_still_validates_the_field_name() -> None:
    """降序前缀不能成为绕过字段校验的通道。"""
    with pytest.raises(ValueError, match="引用了未声明字段"):
        normalize_api_v2_data_contract(_manifest(["-missing_field"]))


def test_bare_descending_prefix_is_rejected() -> None:
    """只有 ``-`` 没有字段名属非法声明。"""
    with pytest.raises(ValueError, match="必须是标识符"):
        normalize_api_v2_data_contract(_manifest(["-"]))


def test_prefix_must_be_adjacent_to_the_field_name() -> None:
    """``"- f"`` 属拼写错误，不得被静默规范化成 ``-f``。"""
    with pytest.raises(ValueError, match="必须是标识符"):
        normalize_api_v2_data_contract(_manifest(["- committed_at"]))


def test_same_field_with_opposite_direction_is_rejected_as_duplicate() -> None:
    """``"x"`` 与 ``"-x"`` 指向同一字段，重复声明必须拒绝。"""
    with pytest.raises(ValueError, match="不能重复"):
        normalize_api_v2_data_contract(_manifest(["committed_at", "-committed_at"]))


def _relation_manifest(relation_ordering: list[str], target_ordering: list[str]) -> dict[str, Any]:
    """构造含正方向关系的两模型 manifest，可分别指定两侧排序。"""
    return {
        "api_version": 2,
        "database_models": [
            {
                "name": "Commit",
                "table": "commit",
                "fields": {"id": {"type": "uuid"}, "branch_id": {"type": "uuid"}},
                "access": {
                    "operations": ["get", "list"],
                    "readable_fields": ["id", "branch_id"],
                    "writable_fields": [],
                    "filters": {},
                    "ordering": [],
                    "scope": {"kind": "plugin"},
                },
                "relations": [
                    {
                        "name": "branch",
                        "target": "Branch",
                        "direction": "forward",
                        "local_field": "branch_id",
                        "remote_field": "id",
                        "cardinality": "one",
                        "operations": ["read"],
                        "filters": {},
                        "ordering": relation_ordering,
                    }
                ],
            },
            {
                "name": "Branch",
                "table": "branch",
                "fields": {"id": {"type": "uuid"}, "committed_at": {"type": "datetime"}},
                "access": {
                    "operations": ["get", "list"],
                    "readable_fields": ["id", "committed_at"],
                    "writable_fields": [],
                    "filters": {},
                    "ordering": target_ordering,
                    "scope": {"kind": "plugin"},
                },
                "relations": [],
            },
        ],
    }


@pytest.mark.parametrize("relation_ordering", [["-committed_at"], ["committed_at"]])
def test_relations_ordering_accepts_both_directions(relation_ordering: list[str]) -> None:
    """关系的排序声明与模型级同语义：前缀不参与字段校验。"""
    contract = normalize_api_v2_data_contract(
        _relation_manifest(relation_ordering, ["-committed_at"]),
    )
    assert contract.plugin_models[0].relations[0].ordering == tuple(relation_ordering)


def test_relations_ordering_still_rejects_unauthorized_field() -> None:
    """关系排序仍不得超出目标模型授权。"""
    with pytest.raises(ValueError, match="引用了目标模型未声明字段"):
        normalize_api_v2_data_contract(_relation_manifest(["-extra"], ["-committed_at"]))
