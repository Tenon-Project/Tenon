"""系统包插件能力验证真实调用身份、仓库名单和当前维护任务；不接受客户端声明的最终用户。"""
from hashlib import sha256
from uuid import UUID
from django.db import transaction
from django.utils import timezone
from src.apps.core.audit.actions import write_registered_audit
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.models import NodeMaintenanceOperation
from src.apps.os_package_proxy.models import NodeRepoBinding, OsProxySession
from src.apps.user_manager.models import User
from . import node_bindings,preheats,sessions

def actor_for(plugin,identity,permission):
    if identity.caller_plugin_id!=plugin or not identity.final_user_id:
        raise PermissionError("缺少可信调用身份")
    actor=User.objects.filter(pk=identity.final_user_id,disable=False).first()
    if not actor or not(authz.is_superuser(actor) or authz.check_user_permission(actor,permission)):
        raise PermissionError("最终用户没有所需权限")
    return actor

@transaction.atomic
def preheat(plugin,identity,gid,architecture,packages_text,key):
    actor=actor_for(plugin,identity,"os_package_proxy.preheat")
    if not isinstance(key,str) or not 1<=len(key)<=128:raise ValueError("幂等键无效")
    scope=sha256(f"{plugin}:{actor.pk}:{key}".encode()).hexdigest()
    job=preheats.submit(UUID(gid),architecture,packages_text,str(actor.pk),scope)
    write_registered_audit(action_id="os_package_proxy.preheat",actor=actor.pk,target_type="os_package_proxy",
        target_id=str(job.pk),payload={"plugin":plugin})
    return {"id":str(job.pk),"status":job.status}

@transaction.atomic
def issue(plugin,identity,oid,repositories):
    actor=actor_for(plugin,identity,"os_package_proxy.read")
    if not isinstance(repositories,list) or not 1<=len(repositories)<=32 or any(not isinstance(v,str) for v in repositories):
        raise ValueError("必须显式限定需要的软件仓库")
    op=NodeMaintenanceOperation.objects.select_for_update(of=("self",)).select_related("node").filter(
        pk=UUID(oid),requested_by=actor,status=NodeMaintenanceOperation.Status.RUNNING,
        operation__in=("check_system_updates","check_package_updates","install_packages","upgrade_packages",
                       "upgrade_all_packages","refresh_package_metadata","search_packages","get_package_info")).first()
    if not op:raise PermissionError("没有可授权的当前任务")
    node_bindings.check(actor,op.node)
    active=NodeRepoBinding.objects.filter(node=op.node,config_state="active",revoked_at__isnull=True).select_related("group").first()
    group=active.group if active else node_bindings.group_for(op.node)
    if OsProxySession.objects.filter(task_id=str(op.pk),plugin_id=plugin,expires_at__gt=timezone.now(),revoked_at__isnull=True).count()>=4:
        raise ValueError("现有会话已达上限")
    result=sessions.issue_session(group,node=op.node,actor=str(actor.pk),task=str(op.pk),ttl=120,
        plugin=plugin,repositories=tuple(sorted(set(repositories))))
    write_registered_audit(action_id="os_package_proxy.session_issue",actor=actor.pk,target_type="os_proxy_session",
        target_id=str(op.pk),payload={"plugin":plugin,"operation":str(op.pk)})
    return {"username":result.username,"password":result.password,"lease_seconds":120,
            "repositories":list(sorted(set(repositories)))}
