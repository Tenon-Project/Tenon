"""模块 manifest 注册表：加载各 app 本地声明的 manifest，做聚合校验并汇总路由等规格。"""
from __future__ import annotations

import re
from dataclasses import dataclass

from django.urls import include, path

from src.apps.core.contracts.cluster_actions import ClusterActionProvider, ClusterActionSpec
from src.apps.core.contracts.audit_payload import AuditPayloadSchema
from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditCategorySpec,
    AuditModuleSpec,
    BusinessLogKindSpec,
    MessageCategorySpec,
    MessageTemplateSpec,
    ModuleManifest,
    PermissionPresetSpec,
    PermissionRequirement,
    SchedulerJobSpec,
)
from src.apps.core.modules.loader import load_module_manifests
from src.apps.core.plugin_services.registry import SystemServiceRegistry


@dataclass(frozen=True)
class ManifestViolation:
    """manifest 校验违规项（错误码 + 消息 + 归属模块）。"""

    code: str
    message: str
    module_id: str = ""


class ModuleManifestRegistry:
    """模块 manifest 的聚合注册表：收集规格、跨模块查重与引用完整性校验。"""

    def __init__(self, manifests: tuple[ModuleManifest, ...] | None = None):
        """初始化注册表；未显式传入时从模块加载器收集全部 manifest。

        Args:
            manifests: 可选的 manifest 元组（None 时自动加载）。
        """
        self._manifests = manifests if manifests is not None else load_module_manifests()
        self._cluster_action_providers: dict[str, ClusterActionProvider] = {}

    @property
    def manifests(self) -> tuple[ModuleManifest, ...]:
        """返回注册表持有的全部模块 manifest。"""
        return self._manifests

    def permission_codes(self) -> set[str]:
        """返回全部模块声明的权限码集合。"""
        return {permission.code for manifest in self._manifests for permission in manifest.permissions}

    def scheduler_job_specs(self) -> tuple[SchedulerJobSpec, ...]:
        """返回所有模块 manifest 声明的调度任务规格。"""
        return tuple(job for manifest in self._manifests for job in manifest.scheduler_jobs)

    def plugin_service_specs(self):
        """返回各模块本地声明、由 Core 聚合的系统服务规格。"""
        return tuple(service for manifest in self._manifests for service in manifest.plugin_services)

    def plugin_service_registry(self) -> SystemServiceRegistry:
        """构建一次显式系统服务索引，并在重复声明时失败关闭。"""
        return SystemServiceRegistry(self.plugin_service_specs())

    def permission_presets(self) -> tuple[PermissionPresetSpec, ...]:
        """返回所有模块 manifest 声明的角色权限预设。"""
        presets = [preset for manifest in self._manifests for preset in manifest.permission_presets]
        return tuple(sorted(presets, key=lambda item: (item.order, item.key)))

    def validate(self) -> list[ManifestViolation]:
        """对全部 manifest 做跨模块查重与引用完整性校验。

        检查项包括：module_id/URL 前缀/权限/预设/路由/WS action/仪表盘/
        调度任务/审计/消息/Guard 各项的重复与归属一致性，权限引用存在性
        及 i18n key 形态。

        Returns:
            违规项列表（空列表表示通过）。
        """
        violations: list[ManifestViolation] = []
        seen_modules: set[str] = set()
        seen_prefixes: set[str] = set()
        seen_permissions: set[str] = set()
        seen_permission_presets: set[str] = set()
        seen_routes: set[str] = set()
        seen_dashboard: set[str] = set()
        seen_jobs: set[str] = set()
        seen_ws: set[tuple[str, str]] = set()
        seen_audit_categories: set[str] = set()
        seen_audit_modules: set[str] = set()
        seen_audit_actions: set[str] = set()
        seen_audit_payload_schemas: set[str] = set()
        seen_message_categories: set[str] = set()
        seen_message_templates: set[str] = set()
        seen_guard_kinds: set[str] = set()
        seen_guard_scopes: set[str] = set()
        seen_guard_sources: set[str] = set()
        seen_guard_assessors: set[str] = set()
        seen_business_log_kinds: set[tuple[str, str]] = set()

        try:
            self.plugin_service_registry()
        except (TypeError, ValueError) as exc:
            violations.append(ManifestViolation("INVALID_PLUGIN_SERVICE", str(exc)))

        all_permissions = self.permission_codes()
        all_audit_categories = {
            category.id
            for manifest in self._manifests
            for category in manifest.audit_categories
        }
        all_audit_payload_schemas = {
            schema.schema_id
            for manifest in self._manifests
            for schema in manifest.audit_payload_schemas
        }
        all_message_categories = {
            category.id
            for manifest in self._manifests
            for category in manifest.message_categories
        } | {"plugin"}

        for manifest in self._manifests:
            if manifest.module_id in seen_modules:
                violations.append(ManifestViolation("DUP_MODULE", "module_id 重复", manifest.module_id))
            seen_modules.add(manifest.module_id)

            if manifest.url_prefix:
                if manifest.url_prefix in seen_prefixes:
                    violations.append(ManifestViolation("DUP_URL_PREFIX", "URL prefix 重复", manifest.module_id))
                seen_prefixes.add(manifest.url_prefix)

            for permission in manifest.permissions:
                if permission.module_id != manifest.module_id:
                    violations.append(ManifestViolation("PERMISSION_MODULE_MISMATCH", permission.code, manifest.module_id))
                if permission.code in seen_permissions:
                    violations.append(ManifestViolation("DUP_PERMISSION", permission.code, manifest.module_id))
                seen_permissions.add(permission.code)
                _validate_i18n_keys(
                    violations,
                    manifest.module_id,
                    permission.code,
                    (("label_key", permission.label_key), ("description_key", permission.description_key)),
                )

            for preset in manifest.permission_presets:
                if preset.module_id != manifest.module_id:
                    violations.append(ManifestViolation("PERMISSION_PRESET_MODULE_MISMATCH", preset.key, manifest.module_id))
                if preset.key in seen_permission_presets:
                    violations.append(ManifestViolation("DUP_PERMISSION_PRESET", preset.key, manifest.module_id))
                seen_permission_presets.add(preset.key)
                for code in preset.permission_codes:
                    if code not in all_permissions:
                        violations.append(ManifestViolation("PERMISSION_PRESET_CODE_MISSING", code, manifest.module_id))

            for route in manifest.routes:
                if route.name in seen_routes:
                    violations.append(ManifestViolation("DUP_ROUTE", route.name, manifest.module_id))
                seen_routes.add(route.name)
                violations.extend(_validate_requirement(route.permission, all_permissions, manifest.module_id, route.name))

            for action in manifest.websocket_actions:
                key = (action.namespace, action.action)
                if key in seen_ws:
                    violations.append(ManifestViolation("DUP_WS_ACTION", f"{action.namespace}:{action.action}", manifest.module_id))
                seen_ws.add(key)
                violations.extend(_validate_requirement(action.permission, all_permissions, manifest.module_id, action.action))

            for provider in manifest.dashboard_providers:
                if provider.key in seen_dashboard:
                    violations.append(ManifestViolation("DUP_DASHBOARD_PROVIDER", provider.key, manifest.module_id))
                seen_dashboard.add(provider.key)
                violations.extend(_validate_requirement(provider.permission, all_permissions, manifest.module_id, provider.key))

            for job in manifest.scheduler_jobs:
                if job.job_id in seen_jobs:
                    violations.append(ManifestViolation("DUP_SCHEDULER_JOB", job.job_id, manifest.module_id))
                seen_jobs.add(job.job_id)

            for cat in manifest.audit_categories:
                if cat.id in seen_audit_categories:
                    violations.append(ManifestViolation("DUP_AUDIT_CATEGORY", cat.id, manifest.module_id))
                seen_audit_categories.add(cat.id)

            for am in manifest.audit_modules:
                if am.module_id != manifest.module_id:
                    violations.append(ManifestViolation("AUDIT_MODULE_OWNER_MISMATCH", am.id, manifest.module_id))
                if am.id in seen_audit_modules:
                    violations.append(ManifestViolation("DUP_AUDIT_MODULE", am.id, manifest.module_id))
                seen_audit_modules.add(am.id)
                if am.category not in all_audit_categories:
                    violations.append(ManifestViolation("AUDIT_MODULE_CATEGORY_MISSING", am.id, manifest.module_id))
                _validate_i18n_keys(
                    violations, manifest.module_id, am.id, (("label_key", am.label_key),),
                )

            for ac in manifest.audit_actions:
                if ac.id in seen_audit_actions:
                    violations.append(ManifestViolation("DUP_AUDIT_ACTION", ac.id, manifest.module_id))
                seen_audit_actions.add(ac.id)
                if ac.module_id != manifest.module_id:
                    violations.append(ManifestViolation("AUDIT_ACTION_OWNER_MISMATCH", ac.id, manifest.module_id))
                if ac.audit_module_id not in seen_audit_modules:
                    violations.append(ManifestViolation("AUDIT_ACTION_MODULE_MISSING", ac.id, manifest.module_id))
                if ac.payload_schema_id and ac.payload_schema_id not in all_audit_payload_schemas:
                    violations.append(ManifestViolation("AUDIT_ACTION_SCHEMA_MISSING", ac.id, manifest.module_id))
                _validate_i18n_keys(
                    violations,
                    manifest.module_id,
                    ac.id,
                    (("label_key", ac.label_key), ("description_key", ac.description_key), ("message_key", ac.message_key)),
                )

            for schema in manifest.audit_payload_schemas:
                if schema.schema_id in seen_audit_payload_schemas:
                    violations.append(ManifestViolation("DUP_AUDIT_PAYLOAD_SCHEMA", schema.schema_id, manifest.module_id))
                seen_audit_payload_schemas.add(schema.schema_id)
                if schema.version < 1:
                    violations.append(ManifestViolation("AUDIT_PAYLOAD_SCHEMA_VERSION_INVALID", schema.schema_id, manifest.module_id))
                field_names = [field.name for field in schema.fields]
                if len(field_names) != len(set(field_names)):
                    violations.append(ManifestViolation("DUP_AUDIT_PAYLOAD_FIELD", schema.schema_id, manifest.module_id))
                column_keys = [column.key for column in schema.list_columns]
                if len(column_keys) != len(set(column_keys)):
                    violations.append(ManifestViolation("DUP_AUDIT_LIST_COLUMN", schema.schema_id, manifest.module_id))

            for msg_cat in manifest.message_categories:
                if msg_cat.module_id != manifest.module_id:
                    violations.append(ManifestViolation("MESSAGE_CATEGORY_OWNER_MISMATCH", msg_cat.id, manifest.module_id))
                if not _MESSAGE_ID_PATTERN.match(msg_cat.id) or msg_cat.id == "plugin":
                    violations.append(ManifestViolation("MESSAGE_CATEGORY_ID_INVALID", msg_cat.id, manifest.module_id))
                if msg_cat.id in seen_message_categories:
                    violations.append(ManifestViolation("DUP_MESSAGE_CATEGORY", msg_cat.id, manifest.module_id))
                seen_message_categories.add(msg_cat.id)
                _validate_i18n_keys(
                    violations,
                    manifest.module_id,
                    msg_cat.id,
                    (("label_key", msg_cat.label_key), ("description_key", msg_cat.description_key)),
                )

            for msg_tpl in manifest.message_templates:
                if msg_tpl.module_id != manifest.module_id:
                    violations.append(ManifestViolation("MESSAGE_TEMPLATE_OWNER_MISMATCH", msg_tpl.key, manifest.module_id))
                if not _MESSAGE_ID_PATTERN.match(msg_tpl.key):
                    violations.append(ManifestViolation("MESSAGE_TEMPLATE_KEY_INVALID", msg_tpl.key, manifest.module_id))
                if msg_tpl.key in seen_message_templates:
                    violations.append(ManifestViolation("DUP_MESSAGE_TEMPLATE", msg_tpl.key, manifest.module_id))
                seen_message_templates.add(msg_tpl.key)
                if msg_tpl.category not in all_message_categories:
                    violations.append(ManifestViolation("MESSAGE_TEMPLATE_CATEGORY_MISSING", msg_tpl.key, manifest.module_id))
                _validate_i18n_keys(
                    violations,
                    manifest.module_id,
                    msg_tpl.key,
                    (("name_key", msg_tpl.name_key), ("description_key", msg_tpl.description_key)),
                )

            for kind in manifest.guard_kinds:
                if kind.id in seen_guard_kinds:
                    violations.append(ManifestViolation("DUP_GUARD_KIND", kind.id, manifest.module_id))
                seen_guard_kinds.add(kind.id)
                if kind.owner != manifest.module_id:
                    violations.append(ManifestViolation("GUARD_KIND_OWNER_MISMATCH", kind.id, manifest.module_id))
                if kind.handlers is None:
                    violations.append(ManifestViolation("GUARD_KIND_HANDLERS_MISSING", kind.id, manifest.module_id))
                _validate_i18n_keys(
                    violations,
                    manifest.module_id,
                    kind.id,
                    (("label_key", kind.label_key),),
                )

            for scope in manifest.guard_scope_providers:
                if scope.kind in seen_guard_scopes:
                    violations.append(ManifestViolation("DUP_GUARD_SCOPE", scope.kind, manifest.module_id))
                seen_guard_scopes.add(scope.kind)
                if scope.owner != manifest.module_id:
                    violations.append(ManifestViolation("GUARD_SCOPE_OWNER_MISMATCH", scope.kind, manifest.module_id))

            for source in manifest.guard_reviewer_sources:
                if source.id in seen_guard_sources:
                    violations.append(ManifestViolation("DUP_GUARD_REVIEWER_SOURCE", source.id, manifest.module_id))
                seen_guard_sources.add(source.id)
                if source.owner != manifest.module_id:
                    violations.append(ManifestViolation("GUARD_REVIEWER_SOURCE_OWNER_MISMATCH", source.id, manifest.module_id))
                _validate_i18n_keys(
                    violations,
                    manifest.module_id,
                    source.id,
                    (("label_key", source.label_key),),
                )

            for assessor in manifest.guard_risk_assessors:
                if assessor.id in seen_guard_assessors:
                    violations.append(ManifestViolation("DUP_GUARD_ASSESSOR", assessor.id, manifest.module_id))
                seen_guard_assessors.add(assessor.id)
                if assessor.owner != manifest.module_id:
                    violations.append(ManifestViolation("GUARD_ASSESSOR_OWNER_MISMATCH", assessor.id, manifest.module_id))

            for log_kind in manifest.business_log_kinds:
                key = (log_kind.owner, log_kind.kind)
                if key in seen_business_log_kinds:
                    violations.append(ManifestViolation("DUP_BUSINESS_LOG_KIND", f"{log_kind.owner}.{log_kind.kind}", manifest.module_id))
                seen_business_log_kinds.add(key)
                if log_kind.owner != manifest.module_id:
                    violations.append(ManifestViolation("BUSINESS_LOG_KIND_OWNER_MISMATCH", log_kind.kind, manifest.module_id))
                _validate_i18n_keys(
                    violations,
                    manifest.module_id,
                    f"{log_kind.owner}.{log_kind.kind}",
                    (("label_key", log_kind.label_key),),
                )
        return violations

    def business_log_kind_specs(self) -> tuple[BusinessLogKindSpec, ...]:
        """返回所有模块 manifest 声明的业务日志类别规格。"""
        return tuple(spec for m in self._manifests for spec in m.business_log_kinds)

    def get_business_log_kind(self, owner: str, kind: str) -> BusinessLogKindSpec | None:
        """按 owner 和 kind 查找业务日志类别规格。"""
        for m in self._manifests:
            for spec in m.business_log_kinds:
                if spec.owner == owner and spec.kind == kind:
                    return spec
        return None

    def urlpatterns(self):
        """按 manifest 声明的 URL 前缀聚合各模块路由。

        Returns:
            Django URL pattern 列表。
        """
        patterns = []
        for manifest in self._manifests:
            if manifest.url_prefix and manifest.urls_module:
                patterns.append(path(manifest.url_prefix, include(manifest.urls_module)))
        return patterns


    def audit_categories(self) -> tuple[AuditCategorySpec, ...]:
        """返回所有已注册的审计分类，按 order 排序。"""
        cats = [cat for m in self._manifests for cat in m.audit_categories]
        return tuple(sorted(cats, key=lambda c: c.order))

    def audit_modules(self) -> tuple[AuditModuleSpec, ...]:
        """返回所有已注册的审计模块。"""
        return tuple(am for m in self._manifests for am in m.audit_modules)

    def audit_actions(self) -> tuple[AuditActionSpec, ...]:
        """返回所有已注册的审计动作。"""
        return tuple(ac for m in self._manifests for ac in m.audit_actions)

    def audit_payload_schemas(self) -> tuple[AuditPayloadSchema, ...]:
        """返回所有已注册的审计 payload schema。"""
        return tuple(schema for m in self._manifests for schema in m.audit_payload_schemas)

    def get_audit_action(self, action_id: str) -> AuditActionSpec | None:
        """按 action_id 查找审计动作规格。"""
        for m in self._manifests:
            for ac in m.audit_actions:
                if ac.id == action_id:
                    return ac
        return None

    def get_audit_module(self, audit_module_id: str) -> AuditModuleSpec | None:
        """按 audit_module_id 查找审计模块规格。"""
        for m in self._manifests:
            for am in m.audit_modules:
                if am.id == audit_module_id:
                    return am
        return None

    def get_audit_payload_schema(self, schema_id: str) -> AuditPayloadSchema | None:
        """按 schema_id 查找审计 payload schema。"""
        for m in self._manifests:
            for schema in m.audit_payload_schemas:
                if schema.schema_id == schema_id:
                    return schema
        return None

    def message_categories(self) -> tuple[MessageCategorySpec, ...]:
        """返回所有宿主模块声明的站内信分类，按 order/id 排序。"""
        items = [cat for m in self._manifests for cat in m.message_categories]
        return tuple(sorted(items, key=lambda item: (item.order, item.id)))

    def get_message_category(self, category_id: str) -> MessageCategorySpec | None:
        """按分类 ID 查找站内信分类规格。"""
        for m in self._manifests:
            for cat in m.message_categories:
                if cat.id == category_id:
                    return cat
        return None

    def message_templates(self) -> tuple[MessageTemplateSpec, ...]:
        """返回所有宿主模块声明的消息模板。"""
        return tuple(tpl for m in self._manifests for tpl in m.message_templates)

    def get_message_template(self, template_key: str) -> MessageTemplateSpec | None:
        """按模板 key 查找消息模板规格。"""
        for m in self._manifests:
            for tpl in m.message_templates:
                if tpl.key == template_key:
                    return tpl
        return None


    def register_cluster_action_provider(self, provider: ClusterActionProvider) -> None:
        """注册集群动作 provider。provider 内所有 action 以 action_id 为 key 索引。"""
        pid = provider.provider_id
        if pid in self._cluster_action_providers:
            raise ValueError(f"集群动作 provider '{pid}' 已注册")
        for action in provider.get_actions():
            if not action.action_id.startswith(f"{pid}."):
                raise ValueError(
                    f"动作 '{action.action_id}' 的 action_id 必须以 '{pid}.' 为前缀"
                )
        self._cluster_action_providers[pid] = provider

    def get_cluster_action_provider(self, action_id: str) -> ClusterActionProvider | None:
        """根据 action_id 查找对应的 provider（取 action_id 的 provider 前缀部分）。"""
        provider_id = action_id.split(".")[0] if "." in action_id else ""
        return self._cluster_action_providers.get(provider_id)

    def get_all_cluster_actions(self) -> tuple[ClusterActionSpec, ...]:
        """返回所有已注册 provider 的全部动作规格。"""
        actions: list[ClusterActionSpec] = []
        for provider in self._cluster_action_providers.values():
            actions.extend(provider.get_actions())
        return tuple(actions)


def _validate_requirement(
    requirement: PermissionRequirement,
    declared_permissions: set[str],
    module_id: str,
    owner: str,
) -> list[ManifestViolation]:
    """校验权限要求引用的权限码均已声明（public/internal 模式跳过）。

    Args:
        requirement: 权限要求。
        declared_permissions: 全部已声明权限码。
        module_id: 归属模块 ID。
        owner: 引用方标识（用于错误消息）。

    Returns:
        引用未声明权限码对应的违规项列表。
    """
    if requirement.mode in {"public", "internal"}:
        return []
    return [
        ManifestViolation("UNKNOWN_PERMISSION_REF", f"{owner} 引用了未声明权限 {code}", module_id)
        for code in requirement.codes
        if code not in declared_permissions
    ]


# i18n key 必须是小写/数字/下划线/点分隔的标识符（如 permission.runtime.manage、
# cluster_action.execute），不得直接塞中文或其它展示文案——前端按 key 翻译，
# 塞文案会让其它 locale 永久显示中文（zh 用户碰巧正常，属静默 i18n 缺失）。
_I18N_KEY_PATTERN = re.compile(r"^[a-z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$")
_MESSAGE_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


def _validate_i18n_keys(
    violations: list[ManifestViolation],
    module_id: str,
    owner: str,
    candidates: tuple[tuple[str, str], ...],
) -> None:
    """校验 *_key 字段是合法 i18n key（空串跳过，视为未声明）。"""

    for field_name, value in candidates:
        if not value:
            continue
        if not _I18N_KEY_PATTERN.match(value):
            violations.append(
                ManifestViolation(
                    "I18N_KEY_INVALID",
                    f"{owner} 的 {field_name} 不是合法 i18n key（不得填展示文案）: {value!r}",
                    module_id,
                )
            )


default_module_registry = ModuleManifestRegistry()
