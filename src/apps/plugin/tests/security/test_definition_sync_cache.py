"""插件定义同步缓存的安全测试。"""
import pytest
from threading import Event, Thread, current_thread
from django.db import transaction
from django.test.utils import CaptureQueriesContext
from django.db import connection

from src.apps.plugin.core import definitions
from src.apps.plugin.models import Plugin, PluginAuditActionDefinition

pytestmark = [pytest.mark.security, pytest.mark.django_db(transaction=True)]


@pytest.fixture(autouse=True)
def isolated_cache(monkeypatch):
    """隔离缓存状态并创建测试插件。"""
    monkeypatch.setattr(definitions, '_MANIFEST_SYNC_CACHE', {})
    monkeypatch.setattr(definitions, '_MANIFEST_SYNC_EPOCHS', {})
    Plugin.objects.create(name='cache-owner', status='enabled', manifest=manifest())


def manifest():
    """返回测试用插件清单。"""
    return {'id': 'cache-owner', 'permissions': ['audit.define'],
        'audit_actions': [{'action': 'sample.saved', 'module': 'Sample'}]}


def test_definition_registration_does_not_fetch_manifest():
    """定义注册不查询 manifest 字段。"""
    from src.apps.plugin.models import PluginPermissionDefinition, PluginSettingDefinition

    complete = {
        **manifest(),
        'permissions': ['audit.define', 'permission.define', 'setting.define'],
        'permission_nodes': [{'permission': 'plugin.cache-owner.view', 'name': 'View'}],
        'settings': [{'key': 'enabled', 'type': 'bool', 'default': True, 'label': 'Enabled'}],
    }
    with CaptureQueriesContext(connection) as queries:
        definitions.sync_manifest_definitions('cache-owner', complete)
    assert not any('"manifest"' in query['sql'] or '`manifest`' in query['sql'] for query in queries)
    assert PluginPermissionDefinition.objects.filter(
        plugin__name='cache-owner', permission='plugin.cache-owner.view', active=True,
    ).exists()
    assert PluginSettingDefinition.objects.filter(
        plugin__name='cache-owner', key='plugin.cache-owner.enabled', active=True,
    ).exists()
    assert PluginAuditActionDefinition.objects.filter(plugin__name='cache-owner', active=True).exists()


def test_invalidation_removes_all_owner_shapes_without_touching_other_plugins():
    """失效移除所有属主形态缓存，不影响其他插件。"""
    definitions._MANIFEST_SYNC_CACHE.update({
        'cache-owner:full': 'a', 'cache-owner:upsert': 'b', 'cache-owner-other:full': 'c'})
    definitions.invalidate_manifest_sync_cache('cache-owner')
    assert definitions._MANIFEST_SYNC_CACHE == {'cache-owner-other:full': 'c'}


def test_rollback_does_not_leave_a_successful_sync_fingerprint():
    """回滚不留下成功的同步指纹。"""
    with pytest.raises(RuntimeError):
        with transaction.atomic():
            definitions.sync_manifest_definitions('cache-owner', manifest())
            raise RuntimeError('rollback')
    assert not PluginAuditActionDefinition.objects.filter(plugin__name='cache-owner').exists()
    definitions.sync_manifest_definitions('cache-owner', manifest())
    assert PluginAuditActionDefinition.objects.filter(plugin__name='cache-owner', active=True).count() == 1


def test_invalidated_definition_can_be_registered_again():
    """失效后的定义可重新注册。"""
    definitions.sync_manifest_definitions('cache-owner', manifest())
    PluginAuditActionDefinition.objects.filter(plugin__name='cache-owner').update(active=False)
    definitions.invalidate_manifest_sync_cache('cache-owner')
    definitions.sync_manifest_definitions('cache-owner', manifest())
    assert PluginAuditActionDefinition.objects.get(plugin__name='cache-owner').active is True


def test_pending_commit_cannot_restore_an_invalidated_fingerprint():
    """待提交事务不能恢复已失效的指纹。"""
    with transaction.atomic():
        definitions.sync_manifest_definitions('cache-owner', manifest())
        assert 'cache-owner:full' not in definitions._MANIFEST_SYNC_CACHE
        definitions.invalidate_manifest_sync_cache('cache-owner')
    assert 'cache-owner:full' not in definitions._MANIFEST_SYNC_CACHE


def test_default_valued_audit_is_inserted_and_unchanged_repeat_does_not_write():
    """默认值审计被插入，未变更的重复不写入。"""
    value = manifest()['audit_actions'][0]
    record = definitions.register_plugin_audit_action('cache-owner', value, ['audit.define'])
    assert not record._state.adding
    assert PluginAuditActionDefinition.objects.filter(pk=record.pk, active=True).exists()
    with CaptureQueriesContext(connection) as queries:
        again = definitions.register_plugin_audit_action('cache-owner', value, ['audit.define'])
    assert again.pk == record.pk
    assert not any(query['sql'].lstrip().upper().startswith(('INSERT', 'UPDATE', 'DELETE')) for query in queries)


@pytest.mark.parametrize('same_transaction', [True, False])
def test_intervening_sync_invalidates_both_modes_and_prior_committed_fingerprint(same_transaction):
    """ intervening sync invalidates both sync modes and the previously committed fingerprint."""
    original = manifest()
    changed = {**original, 'audit_actions': [*original['audit_actions'],
        {'action': 'extra.saved', 'module': 'Sample'}]}
    definitions.sync_manifest_definitions('cache-owner', original)
    if same_transaction:
        with transaction.atomic():
            definitions.sync_manifest_definitions('cache-owner', changed)
            definitions.sync_manifest_definitions('cache-owner', original)
    else:
        definitions.sync_manifest_definitions('cache-owner', changed, deactivate_missing=False)
        definitions.sync_manifest_definitions('cache-owner', original)
    assert not PluginAuditActionDefinition.objects.get(plugin__name='cache-owner', action='extra.saved').active


def test_older_sync_committing_last_invalidates_newer_fingerprint(monkeypatch):
    """较旧同步最后提交时失效较新指纹。"""
    from django.db import connections

    db = connections['default']
    if db.vendor == 'sqlite':
        # Patch the real DatabaseWrapper, not django.db.connection's thread-local
        # proxy: restoring an attribute on the proxy may delete the wrapper's
        # own transaction_mode and break the next TransactionTestCase flush.
        monkeypatch.setitem(db.settings_dict['OPTIONS'], 'transaction_mode', 'DEFERRED')
        monkeypatch.setattr(db, 'transaction_mode', 'DEFERRED')
    entered, release = Event(), Event()
    ensure = definitions._ensure_plugin_model
    errors = []
    original = manifest()
    older = {**original, 'audit_actions': [{**original['audit_actions'][0], 'description': 'older'}]}
    newer = {**original, 'audit_actions': [{**original['audit_actions'][0], 'description': 'newer'}]}

    def gated_ensure(owner):
        """门控模型确保调用：旧同步线程在放行前持有闸门，随后执行真实确保逻辑。"""
        if current_thread().name == 'older-definition-sync' and not entered.is_set():
            entered.set()
            assert release.wait(10)
        return ensure(owner)

    def sync_older():
        """在独立线程执行较旧清单同步，记录异常并关闭连接。"""
        try:
            definitions.sync_manifest_definitions('cache-owner', older)
        except BaseException as exc:
            errors.append(exc)
        finally:
            connections['default'].close()

    monkeypatch.setattr(definitions, '_ensure_plugin_model', gated_ensure)
    thread = Thread(target=sync_older, name='older-definition-sync')
    thread.start()
    try:
        assert entered.wait(10)
        definitions.sync_manifest_definitions('cache-owner', newer)
    finally:
        release.set()
        thread.join(10)
    assert not thread.is_alive() and not errors
    assert PluginAuditActionDefinition.objects.get(plugin__name='cache-owner').description == 'older'
    definitions.sync_manifest_definitions('cache-owner', newer)
    assert PluginAuditActionDefinition.objects.get(plugin__name='cache-owner').description == 'newer'


def test_removed_permission_invalidates_warmed_catalog_and_rollback_preserves_it():
    """清单移除权限时原子更新目录代次，回滚时保留原授权目录。"""
    from django.test import override_settings
    from src.apps.auth.service import current_permission_generation, get_active_permission_codes, get_permission_catalog_items
    from src.apps.permission_manager.models import PermissionCode

    original = {
        'id': 'cache-owner',
        'permissions': ['permission.define'],
        'permission_nodes': [{'permission': 'plugin.cache-owner.view', 'name': 'View'}],
    }
    removed = {**original, 'permission_nodes': []}
    with override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache', 'LOCATION': 'definition-lp-revocation'}}):
        definitions.sync_manifest_definitions('cache-owner', original)
        code = PermissionCode.objects.get(code='plugin.cache-owner.view')
        before = current_permission_generation()
        assert code.code in get_active_permission_codes()
        assert any(item['code'] == code.code for item in get_permission_catalog_items())
        with pytest.raises(RuntimeError):
            with transaction.atomic():
                definitions.sync_manifest_definitions('cache-owner', removed)
                assert not PermissionCode.objects.get(pk=code.pk).active
                raise RuntimeError('rollback')
        assert PermissionCode.objects.get(pk=code.pk).active
        assert current_permission_generation() == before
        assert code.code in get_active_permission_codes()
        definitions.sync_manifest_definitions('cache-owner', removed)
        assert not PermissionCode.objects.get(pk=code.pk).active
        assert current_permission_generation() != before
        assert code.code not in get_active_permission_codes()
        assert not any(item['code'] == code.code for item in get_permission_catalog_items())
