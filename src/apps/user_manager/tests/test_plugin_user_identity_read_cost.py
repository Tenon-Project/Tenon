"""真实数据库鉴权回归：用户系统服务仅复用单次操作快照。"""
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from django.core.cache import cache
from django.db import close_old_connections, connection
from django.test.utils import CaptureQueriesContext

from src.apps.auth.service import get_permission_snapshot
from src.apps.core.plugin_services.contracts import SystemOperationGrant
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
from src.apps.plugin.core.invocation import (
    InvocationContextManager, create_invocation_context, trusted_plugin_invocation_identity,
)
from src.apps.user_manager.models import User
from src.apps.user_manager.plugin_services import USERS_PLUGIN_SERVICE
from src.plugin_sdk.errors import PluginPermissionError
from src.plugin_sdk.system.users import (
    CurrentUserProfileRequest, UserDisplayNamesRequest, UserPermissionCheckRequest, UserSummariesRequest, VisibleUsersRequest,
)

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def users():
    """真实模型、真实组关系和权威失效信号，不 mock ACL。"""
    suffix = uuid4().hex[:12]
    actor = User.objects.create(userName=f"actor-{suffix}", password="test", passwordSalt=f"a-{suffix}", disable=False)
    other = User.objects.create(userName=f"other-{suffix}", password="test", passwordSalt=f"b-{suffix}", disable=False)
    group, _ = PermissionGroup.objects.get_or_create(key="super_admin", defaults={"name":"super_admin","weight":100})
    if group.disable:
        group.disable = False
        group.save(update_fields=["disable"])
    membership = UserGroupMembership.objects.create(user=actor, group=group)
    cache.clear()
    get_permission_snapshot(actor.id)
    get_permission_snapshot(other.id)
    return actor, other, membership


def invoke(actor, *, delegation=""):
    """为指定用户构造系统服务调用上下文。"""
    return create_invocation_context("system", "identity-tests", "plugin.route", "verify", actor_user_id=actor.id, delegation_id=delegation)


def dispatcher():
    """构建仅注册 users 插件服务的分发器，并返回审计记录收集列表。"""
    records = []
    return SystemServiceDispatcher(SystemServiceRegistry((USERS_PLUGIN_SERVICE,)), audit_sink=records.append), records


def call(dispatch, op, request, *, permitted=True):
    """以可信插件身份分发一次系统服务操作，可选授予或剥离操作许可。"""
    grants = (SystemOperationGrant("users", op, "tests"),) if permitted else ()
    return dispatch.dispatch(trusted_plugin_invocation_identity("identity-tests"), grants, "users", op, request)


def counts(callable_):
    """执行回调并统计其中实际 SELECT 查询数量（排除事务/SET 语句）。"""
    with CaptureQueriesContext(connection) as ctx:
        result = callable_()
    # Exclude transaction/SET statements but count each actual SELECT; auth version may be combined.
    selects=[x["sql"] for x in ctx.captured_queries if x["sql"].lstrip().upper().startswith("SELECT")]
    return result, len(selects)


def test_profile_self_summaries_and_permissions_one_current_account_query(users):
    """自身资料/摘要/权限检查各只产生预期数量的当前账户查询，审计级别为敏感读。"""
    actor, other, membership = users
    dispatch, records = dispatcher()
    with InvocationContextManager(invoke(actor)):
        profile, profile_n = counts(lambda: call(dispatch,"profile.read",CurrentUserProfileRequest()))
        assert profile.is_superuser and profile.role_id == membership.group_id
        self_summary, self_n = counts(lambda: call(dispatch,"summaries.read",UserSummariesRequest((actor.id,actor.id))))
        assert tuple(u.user_id for u in self_summary.users)==(actor.id,)
        mixed, mixed_n = counts(lambda: call(dispatch,"summaries.read",UserSummariesRequest((other.id,actor.id))))
        assert tuple(u.user_id for u in mixed.users)==(other.id,actor.id)
        permission, permission_n = counts(lambda: call(dispatch,"permissions.check",UserPermissionCheckRequest(actor.id,("user.manage","node.view","plugin.manage"))))
        assert permission.allowed
    print("select-counts", {"profile":profile_n,"self":self_n,"mixed":mixed_n,"permissions":permission_n})
    assert [r.operation for r in records] == ["profile.read", "summaries.read", "summaries.read"]
    assert all(r.level=="sensitive_read" for r in records)
    assert (profile_n,self_n,mixed_n,permission_n)==(1,1,2,1)


def test_routine_reads_never_enqueue_but_sensitive_reads_remain_durable(users, settings):
    """例行读取不入审计投递队列，敏感读取（含完整资料、越权检查、成员变更）持久化留痕。"""
    from src.apps.audit.models import AuditDelivery
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    if connection.vendor != "postgresql":
        pytest.skip("requires PostgreSQL audit delivery")
    settings.TENON_AUDIT_DURABLE_DELIVERY = True
    actor, other, membership = users
    User.objects.filter(pk=actor.id).update(email="private@example.org", realName="private", avatar="avatar")
    dispatch = SystemServiceDispatcher(
        SystemServiceRegistry((USERS_PLUGIN_SERVICE,)), audit_sink=PluginCapabilityGateway._audit_system_service_call,
    )
    receipts = AuditDelivery.objects.filter(record__action_id="plugin.system_service.invoke")
    with InvocationContextManager(invoke(actor)):
        with CaptureQueriesContext(connection) as queries:
            for _ in range(10):
                result = call(dispatch, "profile.read", CurrentUserProfileRequest(identity_only=True))
                assert result.user_id == actor.id and result.is_superuser and result.username == actor.userName
                assert (result.email, result.real_name, result.avatar, result.role_id) == ("", "", "", None)
                assert call(dispatch, "permissions.check", UserPermissionCheckRequest(actor.id, ("user.manage",))).allowed
        assert not [q for q in queries if q["sql"].startswith(("INSERT", "UPDATE", "DELETE"))]
        assert not receipts.exists()
        assert call(dispatch, "profile.read", CurrentUserProfileRequest()).email == "private@example.org"
        assert call(dispatch, "permissions.check", UserPermissionCheckRequest(other.id, ("user.manage",))).allowed is False
        membership.delete()
        assert not call(dispatch, "profile.read", CurrentUserProfileRequest(identity_only=True)).is_superuser
        assert not call(dispatch, "permissions.check", UserPermissionCheckRequest(actor.id, ("user.manage",))).allowed
        assert receipts.count() == 3
    with InvocationContextManager(invoke(actor, delegation="approved")):
        call(dispatch, "profile.read", CurrentUserProfileRequest(identity_only=True))
        assert receipts.count() == 4


def test_same_invocation_revocation_and_role_revocation(users):
    """同一调用内角色移除与账户禁用立即生效，可见用户列表随之收缩。"""
    actor, other, membership = users
    dispatch, records = dispatcher()
    with InvocationContextManager(invoke(actor,delegation="host-approved-demo")):
        assert call(dispatch,"profile.read",CurrentUserProfileRequest()).is_superuser
        assert len(call(dispatch,"summaries.read",UserSummariesRequest((other.id,))).users)==1
        membership.delete()  # committed immediately in the real PG fixture
        assert not call(dispatch,"profile.read",CurrentUserProfileRequest()).is_superuser
        assert not call(dispatch,"summaries.read",UserSummariesRequest((other.id,))).users
        assert not call(dispatch,"permissions.check",UserPermissionCheckRequest(other.id,("user.manage",))).allowed
        page=call(dispatch,"visible.list",VisibleUsersRequest(page=1,page_size=1))
        assert tuple(u.user_id for u in page.users)==(actor.id,) and page.total==1
        assert not call(dispatch,"visible.list",VisibleUsersRequest(page=2,page_size=1)).users
        # Bypass model signals deliberately; disable flag must be fresh even in same open invocation.
        def disable():
            """在独立连接中禁用账户，绕过模型信号以验证快照新鲜度。"""
            close_old_connections()
            try:
                User.objects.filter(id=actor.id).update(disable=True)
            finally:
                close_old_connections()
        with ThreadPoolExecutor(max_workers=1) as ex:
            ex.submit(disable).result(timeout=10)
        with pytest.raises(PluginPermissionError):
            call(dispatch,"profile.read",CurrentUserProfileRequest())
        with pytest.raises(PluginPermissionError):
            call(dispatch,"summaries.read",UserSummariesRequest((actor.id,)))
    assert len(records)==7 and all(r.identity.delegation_id=="host-approved-demo" for r in records)


def test_concurrent_invocations_do_not_share_identity_or_acl(users):
    """并发调用不共享身份与 ACL：管理员与普通用户各自独立判定且审计分离。"""
    actor, other, _membership = users
    def request(user, target, delegated):
        """在独立线程与连接中完成一次完整读取流程并返回结果与审计。"""
        close_old_connections()
        try:
            dispatch, records = dispatcher()
            with InvocationContextManager(invoke(user,delegation=delegated)):
                profile=call(dispatch,"profile.read",CurrentUserProfileRequest())
                result=call(dispatch,"summaries.read",UserSummariesRequest((target.id,user.id)))
                with pytest.raises(PluginPermissionError):
                    call(dispatch,"summaries.read",UserSummariesRequest((target.id,)),permitted=False)
            return profile,tuple(u.user_id for u in result.users),records
        finally:
            close_old_connections()
    with ThreadPoolExecutor(max_workers=2) as ex:
        admin=ex.submit(request,actor,other,"delegate-admin")
        regular=ex.submit(request,other,actor,"delegate-other")
        admin_profile,admin_ids,admin_audit=admin.result(timeout=10)
        regular_profile,regular_ids,regular_audit=regular.result(timeout=10)
    assert admin_profile.user_id==actor.id and admin_profile.is_superuser and admin_ids==(other.id,actor.id)
    assert regular_profile.user_id==other.id and not regular_profile.is_superuser and regular_ids==(other.id,)
    assert len(admin_audit)==len(regular_audit)==2
    assert {r.identity.delegation_id for r in admin_audit}=={"delegate-admin"}
    assert {r.identity.delegation_id for r in regular_audit}=={"delegate-other"}


def test_cold_cache_and_global_permission_version_changes(users):
    """冷缓存回源，以及正常授权写入引发的全局代次必须立即生效。"""
    from src.apps.auth.service import current_permission_generation

    actor, other, membership = users
    dispatch, records = dispatcher()
    group = membership.group
    cache.clear()
    with InvocationContextManager(invoke(actor)):
        profile = call(dispatch, "profile.read", CurrentUserProfileRequest())
        assert profile.is_superuser and profile.role_id == group.id
        assert call(dispatch, "summaries.read", UserSummariesRequest((other.id,))).users
        former_version = current_permission_generation()
        group.disable = True
        group.save(update_fields=["disable"])
        assert current_permission_generation() != former_version
        profile = call(dispatch, "profile.read", CurrentUserProfileRequest())
        assert not profile.is_superuser and profile.role_id is None
        assert not call(dispatch, "summaries.read", UserSummariesRequest((other.id,))).users
        assert not call(dispatch, "permissions.check", UserPermissionCheckRequest(actor.id, ("user.manage",))).allowed
        group.disable = False
        group.save(update_fields=["disable"])
        profile = call(dispatch, "profile.read", CurrentUserProfileRequest())
        assert profile.is_superuser and profile.role_id == group.id
    assert len(records) == 6


def test_transactional_role_and_disable_changes_rollback_safe(users):
    """事务中不读旧共享快照、不发布未提交权限；回滚后恢复原账户与授权。"""
    from django.db import transaction

    actor, other, membership = users
    dispatch, records = dispatcher()
    group_id = membership.group_id
    with InvocationContextManager(invoke(actor)):
        assert call(dispatch, "profile.read", CurrentUserProfileRequest()).is_superuser
        with transaction.atomic():
            membership.delete()
            profile = call(dispatch, "profile.read", CurrentUserProfileRequest())
            assert profile.role_id is None and not profile.is_superuser
            assert not call(dispatch, "summaries.read", UserSummariesRequest((other.id,))).users
            User.objects.filter(pk=actor.id).update(disable=True)
            with pytest.raises(PluginPermissionError):
                call(dispatch, "profile.read", CurrentUserProfileRequest())
            transaction.set_rollback(True)
        profile = call(dispatch, "profile.read", CurrentUserProfileRequest())
        assert profile.role_id == group_id and profile.is_superuser
        assert call(dispatch, "summaries.read", UserSummariesRequest((other.id,))).users
    assert len(records) == 5


def test_database_errors_never_fall_back_to_cached_identity(users):
    """真实 SQL 执行包装故障注入：已有热缓存仍不容许主库查询失败后放行。"""
    from django.db import OperationalError
    from src.plugin_sdk.errors import PluginUnavailableError

    actor, other, _membership = users
    dispatch, records = dispatcher()
    with InvocationContextManager(invoke(actor)):
        assert call(dispatch, "profile.read", CurrentUserProfileRequest()).is_superuser

        def fail_account_query(execute, sql, params, many, context):
            """故障注入：拦截用户表 SELECT 并抛出 OperationalError。"""
            if 'FROM "users"' in sql and sql.lstrip().upper().startswith("SELECT"):
                raise OperationalError("isolated test account SQL unavailable")
            return execute(sql, params, many, context)

        with connection.execute_wrapper(fail_account_query):
            for operation, request in (
                ("profile.read", CurrentUserProfileRequest()),
                ("summaries.read", UserSummariesRequest((actor.id, other.id))),
                ("permissions.check", UserPermissionCheckRequest(actor.id, ("user.manage",))),
            ):
                with pytest.raises(PluginUnavailableError):
                    call(dispatch, operation, request)
        assert len(records) == 1
        assert call(dispatch, "profile.read", CurrentUserProfileRequest()).is_superuser


def test_cold_permission_compile_error_denies_other_user_data(users):
    """冷缓存权限表读取失败按原引擎零权限回源，不退回超管或旧快照。"""
    from django.db import OperationalError

    actor, other, _membership = users
    dispatch, records = dispatcher()
    cache.clear()

    def fail_permission_query(execute, sql, params, many, context):
        """故障注入：拦截权限组关系表查询并抛出 OperationalError。"""
        if 'FROM "perm_user_group"' in sql and 'FROM "users"' not in sql:
            raise OperationalError("isolated test permission SQL unavailable")
        return execute(sql, params, many, context)

    with InvocationContextManager(invoke(actor)):
        with connection.execute_wrapper(fail_permission_query):
            profile = call(dispatch, "profile.read", CurrentUserProfileRequest())
            assert not profile.is_superuser and profile.role_id is None
            assert not call(dispatch, "summaries.read", UserSummariesRequest((other.id,))).users
            assert not call(dispatch, "permissions.check", UserPermissionCheckRequest(actor.id, ("user.manage",))).allowed
        assert len(records) == 3
    cache.clear()

def test_presentation_summaries_skip_audit_without_expanding_visibility(users, settings):
    """常规身份展示不写审计，完整联系方式和委托访问仍留痕。"""
    from src.apps.audit.models import Audit
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    settings.TENON_AUDIT_DURABLE_DELIVERY = False
    actor, other, membership = users
    User.objects.filter(pk=actor.pk).update(email="actor-private@example.invalid", realName="Actor")
    User.objects.filter(pk=other.pk).update(email="other-private@example.invalid", realName="Other")
    dispatch = SystemServiceDispatcher(SystemServiceRegistry((USERS_PLUGIN_SERVICE,)),
                                       audit_sink=PluginCapabilityGateway._audit_system_service_call)
    records = Audit.objects.filter(action_id="plugin.system_service.invoke")
    baseline = records.count()
    with InvocationContextManager(invoke(actor)):
        with CaptureQueriesContext(connection) as queries:
            projected = call(dispatch, "summaries.read", UserSummariesRequest((actor.id, other.id), presentation_only=True))
            assert {row.user_id for row in projected.users} == {actor.id, other.id}
            assert all(row.email == "" and row.real_name for row in projected.users)
            assert len(call(dispatch, "display_names.read", UserDisplayNamesRequest((actor.id, other.id))).users) == 2
        assert not [q for q in queries if q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))]
        assert not [q for q in queries if q["sql"].startswith("SELECT") and '"users"."email"' in q["sql"]]
        assert records.count() == baseline
        full = call(dispatch, "summaries.read", UserSummariesRequest((actor.id, other.id)))
        assert {row.email for row in full.users} == {"actor-private@example.invalid", "other-private@example.invalid"}
        assert records.count() == baseline + 1
        membership.delete()
        projected = call(dispatch, "summaries.read", UserSummariesRequest((actor.id, other.id), presentation_only=True))
        assert [row.user_id for row in projected.users] == [actor.id]
        assert records.count() == baseline + 1
        assert not call(dispatch, "permissions.check", UserPermissionCheckRequest(actor.id, ("user.manage",))).allowed
        assert records.count() == baseline + 2
    with InvocationContextManager(invoke(actor, delegation="approved")):
        call(dispatch, "summaries.read", UserSummariesRequest((actor.id,), presentation_only=True))
        assert records.count() == baseline + 3
