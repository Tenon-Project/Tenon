"""Only typed, target-bound package actions may obtain scoped repository identities."""
from __future__ import annotations
import asyncio,hashlib,json,re
from dataclasses import dataclass
from datetime import timedelta
from uuid import uuid5,NAMESPACE_URL
from asgiref.sync import sync_to_async
from django.db import transaction
from django.utils import timezone
from src.apps.os_package_proxy.models import ManagedPlaybookPackageReceipt,RepoGroup,NodeRepoBinding
from src.apps.os_package_proxy.services import node_bindings,sessions
from src.apps.node_manager.models import Node,NodeMaintenanceOperation,NodeSshCredential
from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService
from src.apps.user_manager.models import User

MARKER="#!tenon/package-v1"
OPERATIONS={"refresh_package_metadata","search_packages","get_package_info","install_packages","upgrade_packages"}

@dataclass(frozen=True)
class Action:
    transport:str
    operation:str
    packages:tuple
    query:str

def parse(text):
    if not isinstance(text,str) or not text.lstrip().startswith("#!tenon/package"):return None
    marker,sep,body=text.partition("\n")
    if not sep or marker!=MARKER or len(body)>4096:raise ValueError("包动作类型或格式无效")
    def unique(rows):
        d={}
        for k,v in rows:
            if k in d:raise ValueError("包动作存在重复字段")
            d[k]=v
        return d
    d=json.loads(body,object_pairs_hook=unique)
    if not isinstance(d,dict) or set(d)-{"transport","operation","packages","query"} or d.get("operation") not in OPERATIONS or d.get("transport","agent") not in ("agent","openwrt_ssh"):raise ValueError("包动作字段不合法")
    pk=d.get("packages",[]);q=d.get("query","");op=d["operation"]
    if not isinstance(pk,list) or not isinstance(q,str) or len(pk)>32 or any(not isinstance(x,str) or not re.fullmatch(r"[a-z0-9][a-z0-9.+_-]{0,126}",x) for x in pk) or len(set(pk))!=len(pk):
        raise ValueError("包名必须是固定的合法软件包名")
    if (op in ("get_package_info","install_packages","upgrade_packages"))!=bool(pk) or (op=="search_packages")!=bool(q) or q and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,125}",q):
        raise ValueError("该包动作的包名或查询条件不符")
    return Action(d.get("transport","agent"),op,tuple(pk),q)

def exact_guard(guard_id,*,actor,group,binding,text):
    from src.apps.core.guard.models import GuardConfirmation,GuardRequest
    if not guard_id:return False
    threshold=timezone.now()-timedelta(minutes=30)
    common=dict(id=guard_id,kind_id="cluster.playbook.run",scope_kind="group",scope_id=str(group))
    row=GuardRequest.objects.filter(**common,requester_user_id=actor,decided_at__gte=threshold,status__in=["approved","dispatched"]).first()
    if row is None:row=GuardConfirmation.objects.filter(**common,actor_user_id=actor,confirmed_at__gte=threshold,status__in=["confirmed","dispatched"]).first()
    if row is None:return False
    payload=row.payload
    return isinstance(payload,dict) and payload.get("shell")==text and all((sorted(payload.get(k,[]))==v if k=="node_uuids" else payload.get(k)==v) for k,v in binding.items())

def access(actor_id,node_id,ssh_mode):
    from src.apps.core.authz.service import default_authorization_service
    from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService
    actor=User.objects.get(pk=actor_id,disable=False);node=Node.objects.get(pk=node_id,delete_state=Node.DeleteState.NONE)
    node_bindings.check(actor,node)
    if (node.safe_flags or {}).get("system_maintenance") is not True or not NodeMaintenanceModeService.is_node_schedulable(str(node.pk)):
        raise PermissionError("维护开关关闭或当前窗口禁止包操作")
    if ssh_mode and not default_authorization_service.is_superuser(actor):raise PermissionError("无代理的受限 SSH 包维护仅对管理员开放")
    return actor,node

def agent_start(node_id,act,actor_id,receipt_id,validate):
    with transaction.atomic():
        actor,node=access(actor_id,node_id,False)
        cmd=NodeMaintenanceService.validate_request(dict(operation=act.operation,packages=list(act.packages),query=act.query,idempotency_key="playbook-"+str(receipt_id)))
        if not RepoGroup.objects.filter(enabled=True).exists():raise ValueError("尚未配置受管软件源")
        binding=NodeRepoBinding.objects.filter(node=node,config_state="active",revoked_at__isnull=True).first()
        if not binding:node_bindings.group_for(node) # no match is a hard error
        elif not binding.group.enabled:raise ValueError("绑定的软件源已禁用")
        receipt=ManagedPlaybookPackageReceipt.objects.select_for_update().get(pk=receipt_id,status="reserved")
        inherited=act.operation in ("install_packages","upgrade_packages")
        if inherited and not validate():raise PermissionError("包变更的审批已失效")
        op,_=NodeMaintenanceService.create(node=node,actor=actor,command=cmd,parent_approval_granted=inherited)
        receipt.operation_id=op.pk;receipt.status="sent"
        receipt.save(update_fields=["operation_id","status","updated_at"])
        return op.pk

def registered_ssh(node_id,actor_id):
    from src.apps.node_manager.services.node_installer.credential_store import credential_to_plain
    actor,node=access(actor_id,node_id,True)
    if NodeMaintenanceOperation.objects.filter(node=node,status__in=NodeMaintenanceOperation.ACTIVE_STATUSES).exists():
        raise ValueError("节点已有其他维护动作")
    cfg=NodeSshCredential.objects.get(node=node)
    if not cfg.host_key_sha256:raise PermissionError("未登记 SSH 指纹")
    return credential_to_plain(cfg)

async def ssh_action(node_id,act,actor_id,receipt_id,validate):
    from src.apps.node_manager.services.node_installer.ssh_executor import SshExecutor
    from src.apps.node_manager.services.node_installer.apk_ssh import stage,command
    from src.apps.os_package_proxy.services.matching import SystemProfile,select_group
    from src.apps.node_manager.services.node_installer.panel_trust import panel_trust_pem
    cred=await sync_to_async(registered_ssh)(node_id,actor_id)
    ssh=await SshExecutor().connect(cred,allow_unknown_host=False)
    task="playbook-"+str(receipt_id)
    try:
        probe=await ssh.run("os_repo_probe","test -r /etc/openwrt_release && command -v apk >/dev/null && grep -E '^DISTRIB_(RELEASE|TARGET|ARCH)=' /etc/openwrt_release",timeout=10)
        rows={}
        for line in probe.log.splitlines():
            k,sep,val=line.partition("=")
            if sep and k in ("DISTRIB_RELEASE","DISTRIB_TARGET","DISTRIB_ARCH"):rows[k]=val.strip("'\u0022")
        if not probe.success or len(rows)!=3 or not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?",rows["DISTRIB_RELEASE"]) or not re.fullmatch(r"[\w-]{1,40}/[\w-]{1,40}",rows["DISTRIB_TARGET"]) or not re.fullmatch(r"[\w-]{1,64}",rows["DISTRIB_ARCH"]):raise ValueError("节点未确认 OpenWrt APK 平台")
        profile=SystemProfile("openwrt",rows["DISTRIB_RELEASE"],"",rows["DISTRIB_ARCH"],"apk",rows["DISTRIB_TARGET"],rows["DISTRIB_ARCH"])
        def issue():
            if not validate():raise PermissionError("包动作审批已变化")
            actor,node=access(actor_id,node_id,True)
            group=select_group(profile)
            binding=NodeRepoBinding.objects.filter(node=node).first()
            if binding and not (binding.config_state=="unmanaged" and not binding.token_digest) and (binding.config_state!="active" or binding.group_id!=group.pk or binding.revoked_at):raise ValueError("节点的软件源状态不明确")
            cred=sessions.issue_session(group,node=node,actor=str(actor.pk),task=task,ttl=360)
            return node_bindings.bundle_for(group,node,cred,installer_profile=profile)
        cfg=await sync_to_async(issue)();ca=await sync_to_async(panel_trust_pem)(cfg.origin)
        async with stage(ssh,cfg,ca) as root:
            if not await sync_to_async(validate)():raise PermissionError("包动作审批已变化")
            await sync_to_async(access)(actor_id,node_id,True)
            cmd=command(root,cfg,act.operation,act.packages,act.query,has_ca=bool(ca))
            updated=await sync_to_async(ManagedPlaybookPackageReceipt.objects.filter(pk=receipt_id,status="reserved").update)(status="sent",updated_at=timezone.now())
            if not updated:raise ValueError("包操作回执已过期")
            result=await ssh.run("os_repo_typed",cmd,timeout=300)
            if not result.success:raise ValueError("受审批的包操作未完成；请核对节点状态")
    finally:
        try:await sync_to_async(sessions.revoke_task)(task)
        finally:await ssh.close()

def reconcile(node):
    """Only authoritative, terminal agent receipts can clear a prior uncertain send."""
    q=ManagedPlaybookPackageReceipt.objects.filter(node=node)
    q.filter(status="reserved",updated_at__lt=timezone.now()-timedelta(minutes=10)).update(status="failed_preflight",updated_at=timezone.now())
    active=q.filter(transport="agent",status__in=("sent","unconfirmed"),operation_id__isnull=False)
    active.filter(operation_id__in=NodeMaintenanceOperation.objects.filter(node=node,status="succeeded").values("pk")).update(status="succeeded",updated_at=timezone.now())
    active.filter(operation_id__in=NodeMaintenanceOperation.objects.filter(node=node).exclude(status__in=(*NodeMaintenanceOperation.ACTIVE_STATUSES,"succeeded")).values("pk")).update(status="failed",updated_at=timezone.now())


async def dispatch(run,step,selection,direction,text,guard_id):
    action=parse(text)
    if action is None:return None
    ids=sorted(str(n.uuid) for n in selection.nodes)
    ssh=action.transport=="openwrt_ssh"
    if not 1<=len(ids)<=32 or len(set(ids))!=len(ids) or ssh and len(ids)!=1:raise ValueError("纯 SSH 步骤只允许一个明确目标；集群步骤至多 32 个节点")
    b=dict(run_uuid=str(run.uuid),step_uuid=str(step.uuid),step_order=int(step.order),operation=direction,target_group_id=int(run.target_group_id),node_uuids=ids)
    digest=hashlib.sha256((json.dumps(b,sort_keys=True)+text).encode()).hexdigest()
    actor=run.started_by_id
    valid=lambda:exact_guard(guard_id,actor=actor,group=run.target_group_id,binding=b,text=text)
    if (ssh or action.operation in ("install_packages","upgrade_packages")) and not await sync_to_async(valid)():
        raise PermissionError("包操作须通过绑定本次动作、操作者和节点的显式审批")
    def preflight():
        for n in ids:access(actor,n,ssh)
    await sync_to_async(preflight)()
    receipts=[]
    for n in ids:
        pk=uuid5(NAMESPACE_URL,f"tenon/managed-package/{run.uuid}/{step.uuid}/{direction}/{n}")
        def claim():
            with transaction.atomic():
                node=Node.objects.select_for_update().get(pk=n)
                reconcile(node)
                row,_=ManagedPlaybookPackageReceipt.objects.get_or_create(pk=pk,defaults=dict(node=node,actor_id=str(actor),transport=action.transport,binding=digest))
                if row.binding!=digest or row.actor_id!=str(actor) or row.node_id!=node.pk:raise PermissionError("幂等回执与已审核动作不符")
                if row.status=="succeeded":return False
                if row.status!="pending":raise ValueError("前次包操作仍在运行或结果待核对；不会自动重发")
                if ManagedPlaybookPackageReceipt.objects.filter(node=node,status__in=("reserved","sent","unconfirmed")).exclude(pk=pk).exists():raise ValueError("节点已有待核对包操作")
                row.status="reserved";row.save(update_fields=["status","updated_at"]);return True
        if await sync_to_async(claim)():
            try:
                if ssh:await ssh_action(n,action,actor,pk,valid)
                else:
                    op=await sync_to_async(agent_start)(n,action,actor,pk,valid)
                    for _ in range(150):
                        state=await sync_to_async(lambda:NodeMaintenanceOperation.objects.values_list("status",flat=True).get(pk=op))()
                        if state=="succeeded":break
                        if state not in NodeMaintenanceOperation.ACTIVE_STATUSES:raise ValueError("受控包维护未成功")
                        await asyncio.sleep(2)
                    else:raise TimeoutError("包维护超时，保留节点操作回执")
            except BaseException:
                def record_failure():
                    q=ManagedPlaybookPackageReceipt.objects.filter(pk=pk)
                    q.filter(status="reserved").update(status="failed_preflight",updated_at=timezone.now())
                    q.filter(status="sent").update(status="unconfirmed",updated_at=timezone.now())
                    reconcile(Node.objects.get(pk=n))
                await sync_to_async(record_failure)()
                raise
            await sync_to_async(ManagedPlaybookPackageReceipt.objects.filter(pk=pk).update)(status="succeeded",updated_at=timezone.now())
        receipts.append(str(pk))
    return receipts
