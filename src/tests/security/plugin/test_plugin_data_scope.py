"""插件数据作用域在缺少可信项目身份时失败关闭的测试。"""
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.data_contracts import ConcurrencyGrant, ModelScopeGrant, PluginModelGrant
from src.apps.plugin.core.database import PluginModelRegistry
from src.apps.plugin.core.data_repository import PluginDataRepository


class _QuerySet:
    """假查询集，记录 none() 是否被调用。"""

    def __init__(self):
        """初始化 none() 调用标记。"""
        self.none_called = False

    def filter(self, **_kwargs):
        """返回自身。"""
        return self

    def none(self):
        """标记空集已生效并返回自身。"""
        self.none_called = True
        return self


class _Manager:
    """假模型管理器，返回固定查询集。"""

    def __init__(self, queryset):
        """注入固定的假查询集。"""
        self.queryset = queryset

    def all(self):
        """返回注入的查询集。"""
        return self.queryset


class _Model:
    """假模型类型，管理器在测试中动态注入。"""

    _default_manager = None


def test_project_scope_without_trusted_project_identity_fails_closed():
    """项目作用域缺少可信项目身份时返回空集而非放行全量。"""
    queryset = _QuerySet()
    _Model._default_manager = _Manager(queryset)
    PluginModelRegistry.unregister_plugin("sample")
    PluginModelRegistry.register("sample", "Record", _Model)
    grant = PluginModelGrant(
        name="Record", table="records", declared_fields=frozenset({"id", "project_id"}),
        operations=frozenset({"list"}), readable_fields=frozenset({"id", "project_id"}),
        writable_fields=frozenset(), filters=(), ordering=frozenset(), max_page_size=100,
        scope=ModelScopeGrant(kind="project", project_field="project_id"), concurrency=ConcurrencyGrant(),
    )
    identity = PluginInvocationIdentity(
        caller_plugin_id="sample", final_user_id=1, project_ids=(), invocation_id="request-1", source="event",
    )
    repository = PluginDataRepository(plugin_id="sample", identity=identity, grants=(grant,))
    try:
        result = repository._visible_queryset(grant)
    finally:
        PluginModelRegistry.unregister_plugin("sample")

    assert result.none_called is True
