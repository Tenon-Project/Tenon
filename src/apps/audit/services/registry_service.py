"""审计注册元数据查询服务。"""
from __future__ import annotations

from src.apps.core.audit.plugin_action_ids import encode_plugin_audit_action_id
from src.apps.core.modules.registry import default_module_registry


class AuditRegistryService:
    """从模块清单读取审计分类、模块、动作与 Schema 定义。"""

    @staticmethod
    def get_registry() -> dict:
        """聚合已注册的内置与插件审计元数据。

        Returns:
            包含 ``categories``、``modules``、``actions`` 与 ``schemas`` 列表的字典，可直接用于 API 序列化。
        """
        categories = [
            {
                "id": item.id,
                "labelKey": item.label_key,
                "order": item.order,
            }
            for item in default_module_registry.audit_categories()
        ]
        modules = [
            {
                "id": item.id,
                "moduleId": item.module_id,
                "labelKey": item.label_key,
                "category": item.category,
                "permissionToView": item.permission_to_view,
            }
            for item in default_module_registry.audit_modules()
        ]
        actions = [
            {
                "id": item.id,
                "auditModuleId": item.audit_module_id,
                "moduleId": item.module_id,
                "labelKey": item.label_key,
                "severity": item.severity,
                "sensitive": item.sensitive,
                "requiresActor": item.requires_actor,
                "payloadSchemaId": item.payload_schema_id,
                "descriptionKey": item.description_key,
                "messageKey": item.message_key,
                "messageParamsSchema": list(item.message_params_schema),
            }
            for item in default_module_registry.audit_actions()
        ]
        schemas = [
            {
                "schemaId": item.schema_id,
                "version": item.version,
                "fields": [
                    {
                        "name": field.name,
                        "type": field.type,
                        "labelKey": field.label_key,
                        "redact": field.redact,
                        "indexable": field.indexable,
                        "pii": field.pii,
                        "enum": list(field.enum),
                    }
                    for field in item.fields
                ],
                "listColumns": [
                    {
                        "key": column.key,
                        "labelKey": column.label_key,
                        "width": column.width,
                        "component": column.component,
                        "sortable": column.sortable,
                        "filterable": column.filterable,
                    }
                    for column in item.list_columns
                ],
                "detailComponent": item.detail_component,
                "listComponent": item.list_component,
            }
            for item in default_module_registry.audit_payload_schemas()
        ]
        plugin_modules, plugin_actions = AuditRegistryService._plugin_registry_items()
        modules.extend(plugin_modules)
        actions.extend(plugin_actions)
        return {
            "categories": categories,
            "modules": modules,
            "actions": actions,
            "schemas": schemas,
        }

    @staticmethod
    def _plugin_registry_items() -> tuple[list[dict], list[dict]]:
        """读取已安装插件声明的审计模块和动作。

        插件审计定义仍由 ``PluginAuditActionDefinition`` 持久化，本服务仅做聚合展示。

        Returns:
            由启用/禁用状态插件的活跃审计定义生成的 ``(modules, actions)`` 二元组。
        """
        try:
            from src.apps.plugin.models import PluginAuditActionDefinition
        except Exception:
            return [], []

        definitions = (
            PluginAuditActionDefinition.objects
            .filter(active=True, plugin__status__in=["enabled", "disabled"])
            .select_related("plugin")
            .order_by("plugin__name", "module", "action")
        )
        modules_by_id: dict[str, dict] = {}
        actions: list[dict] = []
        for item in definitions:
            module_id = f"plugin:{item.plugin.name}:{item.module}"
            modules_by_id.setdefault(module_id, {
                "id": module_id,
                "moduleId": f"plugin:{item.plugin.name}",
                "labelKey": "",
                "category": "operation",
                "permissionToView": "audit.read",
                "label": item.module,
                "pluginId": item.plugin.name,
            })
            actions.append({
                "id": encode_plugin_audit_action_id(item.plugin.name, item.module, item.action),
                "auditModuleId": module_id,
                "moduleId": f"plugin:{item.plugin.name}",
                "labelKey": "",
                "severity": "info",
                "sensitive": False,
                "requiresActor": True,
                "payloadSchemaId": None,
                "descriptionKey": "",
                "messageKey": "",
                "messageParamsSchema": [],
                "label": item.action,
                "description": item.description,
                "pluginId": item.plugin.name,
            })
        return list(modules_by_id.values()), actions
