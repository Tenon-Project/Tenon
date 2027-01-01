"""节点绑定由既有节点级授权保护；一次性凭证仅通过受控 mTLS RPC 发送。"""
from __future__ import annotations
from uuid import UUID,uuid4
import os
from django.db import transaction
from src.apps.core.authz.resource import default_resource_authz_service
from src.apps.node_manager.models import Node,NodeSystemProfile
from src.apps.node_manager.rpc.system_operation import default_system_operation_rpc
from src.apps.os_package_proxy.models import NodeRepoBinding, RepoGroup
from src.gen.tenon_proto.tenon.node.v1 import system_operation_pb2 as pb
from . import sessions
from .arch import architecture
from .matching import SystemProfile,select_group
from .routing import components
from src.apps.core.outbound.transport import origin as checked_origin
from urllib.parse import urlsplit

def profile_for(node):
    profile=NodeSystemProfile.objects.get(node=node)
    if node.delete_state!=Node.DeleteState.NONE or "os_package_proxy_v1" not in profile.capabilities:
        raise ValueError("节点尚未声明受管源能力")
    return profile

def group_for(node):
    p=profile_for(node)
    return select_group(SystemProfile(p.linux_id,p.version_id,p.version_codename,p.openwrt_arch or p.architecture,p.package_manager,p.openwrt_target,p.openwrt_arch,p.kernel_vermagic))

def check(actor,node,permission="node.maintenance.execute"):
    if not actor or actor.disable or not default_resource_authz_service.can_node(actor,node.pk,permission):
        raise PermissionError("无权管理该节点")

def bundle_for(group,node,issued,*,installer_profile=None):
    p=installer_profile if installer_profile is not None else profile_for(node)
    if not group.enabled:raise ValueError("仓库组已禁用")
    fmt="apt" if p.package_manager in ("apt","apt-get") else "yum" if p.package_manager in ("dnf","dnf5","yum") else "apk" if p.package_manager=="apk" else ""
    if not fmt or group.os_family!=("debian" if fmt=="apt" else p.linux_id.lower() if fmt=="apk" else "rhel"):raise ValueError("节点类型与组不符")
    arch=architecture(getattr(p,"openwrt_arch","") or p.architecture,fmt)
    public=os.environ.get("TENON_OS_REPO_PUBLIC_ORIGIN","").rstrip("/")
    checked_origin(public)
    u=urlsplit(public)
    if u.path or u.query or u.fragment:raise ValueError("面板公共地址必须是 HTTPS origin")
    members=group.memberships.filter(enabled=True).select_related("repository").order_by("priority","pk")
    entries=[]
    for m in members:
        repo=m.repository
        if repo.format!=fmt or arch not in (repo.allowed_arches if fmt=="apk" else repo.architectures):continue
        if fmt=="apk":
            from .apk_metadata import named_keys,partitions
            named_keys(repo.signing_public_keys_json)
            if (repo.apk_layout=="alpine")!=(group.os_family=="alpine"):raise ValueError("APK 布局不兼容")
            paths=[]
            version=p.version_id
            for part in sorted(partitions(repo)):
                bits=part.split("/")
                if group.os_family=="alpine":
                    if bits[-1]!=arch or (bits[0]!="edge" and bits[0].lstrip("v") not in (version,".".join(version.split(".")[:2]))):continue
                    paths.append("/".join(bits[:-1]))
                elif bits[0]!=version:continue
                elif repo.apk_layout=="openwrt_feed" and bits[2]==arch:paths.append(part+"/packages.adb")
                elif repo.apk_layout=="openwrt_target" and "/".join(bits[2:4])==p.openwrt_target and (bits[4]=="packages" or bits[-1]==p.kernel_vermagic):paths.append(part+"/packages.adb")
            if paths:entries.append(pb.ManagedRepoEntry(slug=repo.repo_slug,apk_paths=paths,apk_os=group.os_family,
                apk_public_keys={k["name"]:k["pem"] for k in repo.signing_public_keys_json},package_signature_required=True))
            continue
        if not repo.gpg_public_key or not repo.repo_gpgcheck:raise ValueError("仓库元数据签名未就绪")
        release=""
        if repo.use_path_variables:
            release=next((v for v in (p.version_id,p.version_id.split(".")[0]) if v and v in repo.allowed_releasevers),"")
            if not release or arch not in repo.allowed_basearches:continue
        entries.append(pb.ManagedRepoEntry(slug=repo.repo_slug,suites=repo.suites,components=repo.components,
            public_key=repo.gpg_public_key,releasever=release,basearch=arch if release else "",
            package_signature_required=repo.gpgcheck))
    if not 1<=len(entries)<=32:raise ValueError("节点没有适用的已签名仓库")
    return pb.ManagedRepoBundle(origin=public,format=fmt,arch=arch,username=issued.username,password=issued.password,entries=entries)

def task_bundle(node,task,actor,ttl):
    """仅配置了中央仓库的实例使用临时源；已启用时不回退系统公网。"""
    if not RepoGroup.objects.filter(enabled=True).exists():return None
    p = NodeSystemProfile.objects.filter(node=node).only("os_family","package_manager").first()
    if p and (p.os_family in ("windows", "macos", "darwin", "bsd")
              or p.package_manager in ("pacman", "zypper", "pkg", "brew", "windows_update")):
        return None
    check(actor,node)
    binding=NodeRepoBinding.objects.filter(node=node).first()
    if binding and binding.config_state=="active" and not binding.revoked_at:
        if not binding.group.enabled:raise ValueError("绑定源组已禁用")
        if binding.group.os_family!="openwrt":return None
        # Scope is additive on OpenWrt; an Agent-invoked operation must never implicitly use stock sources.
        group=binding.group
    elif binding and binding.config_state not in ("unmanaged",):raise ValueError("节点源状态待核对")
    else:group=group_for(node)
    creds=sessions.issue_session(group,node=node,actor=str(actor.pk),task=task,ttl=ttl)
    try:return bundle_for(group,node,creds)
    except Exception:
        sessions.revoke_task(task);raise

def status(node,actor):
    check(actor,node,"node.view")
    b=NodeRepoBinding.objects.filter(node=node).first()
    return {"state":b.config_state if b else "unmanaged","group":str(b.group_id) if b else None,
        "revision":b.last_applied_revision if b else 0,"credential_version":b.credential_version if b else 0}

def apply(node,actor,group_id=None,rotate=False):
    check(actor,node);profile_for(node)
    gid=UUID(group_id) if group_id else None
    with transaction.atomic():
        Node.objects.select_for_update().get(pk=node.pk)
        old=NodeRepoBinding.objects.select_for_update().filter(node=node).first()
        if old and old.config_state not in ("active","unmanaged"):raise ValueError("另一个托管操作待核对")
        if rotate and (not old or old.config_state!="active"):raise ValueError("未激活托管源")
        group=(old.group if rotate else RepoGroup.objects.get(pk=gid,enabled=True) if gid else group_for(node))
        if old and old.config_state=="active" and old.group_id!=group.pk:raise ValueError("切换源组前请先回滚")
        b=old or NodeRepoBinding(node=node)
        b.group=group;b.assignment_mode="manual" if gid else ("manual" if rotate and b.assignment_mode=="manual" else "rule")
        b.config_state="applying";b.save()
        issued=sessions.rotate_binding(b.pk)
        bundle=bundle_for(group,node,issued)
        req=str(uuid4());revision=b.last_applied_revision+1
    try:
        res=default_system_operation_rpc.managed_repo(str(node.pk),"apply",actor_user_id=actor.pk,
            request_id=req,revision=revision,bundle=bundle)
        if res.state!="active" or res.revision!=revision or not res.snapshot_id:raise ValueError("节点未确认受管源")
        NodeRepoBinding.objects.filter(pk=b.pk,config_state="applying").update(config_state="active",backup_snapshot_id=res.snapshot_id,last_applied_revision=revision,last_error="")
    except Exception:
        NodeRepoBinding.objects.filter(pk=b.pk,config_state="applying").update(config_state="failed",last_error="apply_unconfirmed")
        sessions.revoke_binding(b.pk)
        raise
    return status(node,actor)

def restore(node,actor):
    check(actor,node)
    with transaction.atomic():
        b=NodeRepoBinding.objects.select_for_update().get(node=node)
        if b.config_state=="unmanaged":return status(node,actor)
        if b.config_state not in ("failed","active"):raise ValueError("另一个托管操作待核对")
        b.config_state="restoring";b.save(update_fields=("config_state",));sessions.revoke_binding(b.pk)
    try:
        remote=default_system_operation_rpc.managed_repo(str(node.pk),"status",actor_user_id=actor.pk)
        snap=b.backup_snapshot_id or remote.snapshot_id
        if remote.state!="unmanaged":
            if not snap or remote.snapshot_id!=snap:raise ValueError("源快照不匹配")
            res=default_system_operation_rpc.managed_repo(str(node.pk),"restore",actor_user_id=actor.pk,request_id=str(uuid4()),snapshot_id=snap)
            if res.state!="unmanaged":raise ValueError("节点未确认恢复")
        NodeRepoBinding.objects.filter(pk=b.pk).update(config_state="unmanaged",backup_snapshot_id="",last_error="")
    except Exception:
        NodeRepoBinding.objects.filter(pk=b.pk).update(config_state="failed",last_error="restore_unconfirmed");raise
    return status(node,actor)
