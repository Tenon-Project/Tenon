from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.data_contracts import ConcurrencyGrant, ModelScopeGrant, PluginModelGrant
from src.apps.plugin.core.database import PluginModelRegistry
from src.apps.plugin.core.data_repository import PluginDataRepository


class _QuerySet:
    def __init__(self):
        self.none_called = False

    def filter(self, **_kwargs):
        return self

    def none(self):
        self.none_called = True
        return self


class _Manager:
    def __init__(self, queryset):
        self.queryset = queryset

    def all(self):
        return self.queryset


class _Model:
    _default_manager = None


def test_project_scope_without_trusted_project_identity_fails_closed():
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
