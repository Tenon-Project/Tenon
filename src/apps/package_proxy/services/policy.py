"""pip 中央代理源规则校验：分配合法性与登记写入。

按任务单共同契约：冲突或未获授权时停止，不降级到公共源；
禁用组不可被规则分配。完整解析（显式组 > 清单映射 > 规则 > 默认组）
属 T03，本文件只承载 T02 需要的分配校验。
"""

from __future__ import annotations

from django.db import transaction

from src.apps.package_proxy.models import SourceGroup, SourceRule


def ensure_rule_assignable(rule: SourceRule) -> None:
    """校验一条规则可安全分配到其目标源组。

    Args:
        rule: 待写入的规则实体（未保存或已保存均可）。

    Raises:
        ValueError: 目标组不存在或已禁用——冲突时显式停止，
        不静默改配到其他组。
    """
    if rule.group_id is None:
        raise ValueError("规则缺少目标源组")
    try:
        group = SourceGroup.objects.get(pk=rule.group_id)
    except SourceGroup.DoesNotExist as exc:
        raise ValueError("目标源组不存在") from exc
    if not group.enabled:
        raise ValueError(f"目标源组已禁用，不可分配: {group.group_id}")


@transaction.atomic
def upsert_rule(rule: SourceRule) -> SourceRule:
    """登记一条源规则：先校验分配合法性再落库。

    同组同类型同模式的重复登记由数据库唯一约束拒绝；
    幂等重放同一载荷时返回既有实体。
    """
    ensure_rule_assignable(rule)
    existing = SourceRule.objects.filter(
        group_id=rule.group_id,
        rule_kind=rule.rule_kind,
        package_pattern=rule.package_pattern,
    ).first()
    if existing is not None:
        return existing
    rule.save()
    return rule
