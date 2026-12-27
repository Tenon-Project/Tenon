"""维护资源保护规则的事务化管理与审计。"""
from __future__ import annotations

from dataclasses import dataclass

from django.db import transaction

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.node_manager.models import MaintenanceProtectionRule


@dataclass(frozen=True)
class ProtectionRuleCommand:
    """创建或更新维护保护规则的不可变命令。"""

    scope: str
    resource_type: str
    selector: dict[str, object]
    enabled: bool


class MaintenanceProtectionRuleService:
    """维护资源保护规则的事务化管理与审计。"""

    @classmethod
    def create(
        cls, *, node_uuid: str, command: ProtectionRuleCommand, actor, can_manage_global: bool,
    ) -> MaintenanceProtectionRule:
        """创建维护保护规则，并在事务提交后写入审计。

        Args:
            node_uuid: 归属节点 UUID（scope 为 node 时使用）。
            command: 规则创建命令。
            actor: 操作者用户。
            can_manage_global: 是否具备管理全局规则的权限。

        Returns:
            创建的 MaintenanceProtectionRule 实例。

        Raises:
            PermissionError: 无权限却尝试管理全局规则。
        """
        if command.scope == "global" and not can_manage_global:
            raise PermissionError("没有管理全局维护保护规则的权限")
        with transaction.atomic():
            rule = MaintenanceProtectionRule.objects.create(
                scope=command.scope,
                node_id=node_uuid if command.scope == "node" else None,
                resource_type=command.resource_type,
                selector=command.selector,
                enabled=command.enabled,
            )
            transaction.on_commit(lambda: cls._audit(rule_id=str(rule.pk), actor_id=actor.id, phase="created", scope=rule.scope, resource_type=rule.resource_type, node_uuid=str(rule.node_id or "")))
            return rule

    @classmethod
    def update(
        cls, *, rule_id: int, node_uuid: str, command: ProtectionRuleCommand, actor, can_manage_global: bool,
    ) -> MaintenanceProtectionRule:
        """更新维护保护规则，并在事务提交后写入审计。

        Args:
            rule_id: 规则主键。
            node_uuid: 归属节点 UUID（用于作用域校验）。
            command: 规则更新命令。
            actor: 操作者用户。
            can_manage_global: 是否具备管理全局规则的权限。

        Returns:
            更新后的 MaintenanceProtectionRule 实例。

        Raises:
            PermissionError: 无权限却涉及全局规则。
            LookupError: 规则不存在或不属于该节点。
        """
        with transaction.atomic():
            rule = cls._scoped_rule(rule_id=rule_id, node_uuid=node_uuid)
            if (rule.scope == "global" or command.scope == "global") and not can_manage_global:
                raise PermissionError("没有管理全局维护保护规则的权限")
            rule.scope = command.scope
            rule.node_id = node_uuid if command.scope == "node" else None
            rule.resource_type = command.resource_type
            rule.selector = command.selector
            rule.enabled = command.enabled
            rule.save(update_fields=["scope", "node", "resource_type", "selector", "enabled"])
            transaction.on_commit(lambda: cls._audit(rule_id=str(rule.pk), actor_id=actor.id, phase="updated", scope=rule.scope, resource_type=rule.resource_type, node_uuid=str(rule.node_id or "")))
            return rule

    @classmethod
    def delete(cls, *, rule_id: int, node_uuid: str, actor, can_manage_global: bool) -> None:
        """删除维护保护规则，并在事务提交后写入审计。

        Args:
            rule_id: 规则主键。
            node_uuid: 归属节点 UUID（用于作用域校验）。
            actor: 操作者用户。
            can_manage_global: 是否具备管理全局规则的权限。

        Raises:
            PermissionError: 无权限却尝试删除全局规则。
            LookupError: 规则不存在或不属于该节点。
        """
        with transaction.atomic():
            rule = cls._scoped_rule(rule_id=rule_id, node_uuid=node_uuid)
            if rule.scope == "global" and not can_manage_global:
                raise PermissionError("没有管理全局维护保护规则的权限")
            rule_id_text = str(rule.pk)
            scope, resource_type, related_node_uuid = rule.scope, rule.resource_type, str(rule.node_id or "")
            rule.delete()
            transaction.on_commit(lambda: cls._audit(rule_id=rule_id_text, actor_id=actor.id, phase="deleted", scope=scope, resource_type=resource_type, node_uuid=related_node_uuid))

    @staticmethod
    def _scoped_rule(*, rule_id: int, node_uuid: str) -> MaintenanceProtectionRule:
        """加行锁获取作用域内的规则；不存在或不属于该节点时抛 LookupError。"""
        rule = MaintenanceProtectionRule.objects.select_for_update().filter(pk=rule_id).first()
        if rule is None or (rule.scope == "node" and str(rule.node_id) != node_uuid):
            raise LookupError("维护保护规则不存在")
        return rule

    @staticmethod
    def _audit(*, rule_id: str, actor_id: int, phase: str, scope: str, resource_type: str, node_uuid: str) -> None:
        """写入规则变更的审计记录（在事务提交后调用）。"""
        default_audit_publisher.write(
            action_id="node_manager.maintenance_protection_rule",
            actor=actor_id,
            target_type="maintenance_protection_rule",
            target_id=rule_id,
            related_node_uuid=node_uuid,
            content=f"维护保护规则 {phase}",
            payload={"phase": phase, "scope": scope, "resource_type": resource_type},
            idempotency_key=f"maintenance-protection-rule:{rule_id}:{phase}",
        )
