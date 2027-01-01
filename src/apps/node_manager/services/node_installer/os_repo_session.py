"""SSH 安装器包源隔离。只在显式启用中央仓库后使用；不要把口令放进命令行。"""
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import PurePosixPath
import re,secrets
from asgiref.sync import sync_to_async
from src.apps.os_package_proxy.services import node_bindings as bindings,sessions
from src.apps.os_package_proxy.services.matching import SystemProfile,select_group
from src.apps.os_package_proxy.services.routing import checked_slug

def _required():
    from src.apps.os_package_proxy.models import RepoGroup
    return RepoGroup.objects.filter(enabled=True).exists()

def _issue(plan,profile):
    from src.apps.node_manager.models import NodeInstallTask
    from src.apps.os_package_proxy.models import NodeRepoBinding
    from django.db import transaction
    with transaction.atomic():
        task=NodeInstallTask.objects.select_for_update(of=("self",)).select_related("node","initiator").get(
            task_id=plan.task_id,node_id=plan.node_uuid,status=NodeInstallTask.Status.RUNNING)
        bindings.check(task.initiator,task.node,"node.maintenance.execute")
        binding=NodeRepoBinding.objects.filter(node=task.node).first()
        if binding and binding.config_state=="active" and not binding.revoked_at and binding.group.enabled:return None
        if binding and binding.config_state!="unmanaged":raise ValueError("托管状态待核对")
        group=select_group(profile)
        creds=sessions.issue_session(group,node=task.node,actor=str(task.initiator_id),task=task.task_id,ttl=1800)
        bundle=bindings.bundle_for(group,task.node,creds,installer_profile=profile)
        if bundle.origin.rstrip("/")!=plan.website_url.rstrip("/"):raise ValueError("软件源地址与 SSH 安装的目标面板不符")
        return bundle

def files(bundle,base,trust):
    out={};sources=[];auth=[];yum=[]
    if not re.fullmatch(r"/run/tenon-osrepo-[0-9a-f]{32}",base):raise ValueError("暂存目录错误")
    for entry in bundle.entries:
        slug=checked_slug(entry.slug);key=slug+".asc";out[key]=entry.public_key
        url=bundle.origin+"/"+bundle.format+"/"+slug+"/"
        # All suite/key/path segments are server-generated and validated before rendering.
        terms=[bundle.arch,*entry.components,*[s for s in entry.suites if s not in ("/","./")]]
        if any(not re.fullmatch(r"[a-zA-Z0-9][A-Za-z0-9.+_~-]{0,127}",t) for t in terms):raise ValueError("软件源配置字段错误")
        if bundle.format=="apt":
            auth.append(f"machine {url} login {bundle.username} password {bundle.password}")
            for suite in entry.suites:
                components=" ".join(entry.components) if suite not in ("/","./") else ""
                sources.append(f"deb [arch={bundle.arch} signed-by={base}/{key}] {url} {suite} {components}".rstrip())
        else:
            if entry.releasever:
                if any(not re.fullmatch(r"[A-Za-z0-9_.-]+",v) for v in (entry.releasever,entry.basearch)):raise ValueError("软件源分区错误")
                url+=entry.releasever+"/"+entry.basearch+"/"
            yum.extend([f"[tenon-{slug}]",f"name=Tenon {slug}",f"baseurl={url}","enabled=1","sslverify=1","repo_gpgcheck=1",
                f"gpgcheck={int(entry.package_signature_required)}",f"gpgkey=file://{base}/{key}",f"username={bundle.username}",
                f"password={bundle.password}",*(["sslcacert="+base+"/panel-ca.pem"] if trust else []),""])
    if sources:out.update({"sources.list":"\n".join(sources)+"\n","auth.conf":"\n".join(auth)+"\n"})
    if yum:out["tenon.repo"]="\n".join(yum)
    if trust:out["panel-ca.pem"]=trust
    return out

@asynccontextmanager
async def installer_package_session(plan,ssh):
    if not await sync_to_async(_required)():
        yield plan;return
    # Read only a few well-known os-release fields. Never source a file or execute its contents.
    probe=await ssh.run("os_repo_probe","grep -E '^(ID|VERSION_ID|VERSION_CODENAME)=' /etc/os-release | head -3; "
        "if [ -r /etc/openwrt_release ]; then grep -E '^(DISTRIB_TARGET|DISTRIB_ARCH)=' /etc/openwrt_release | head -2; fi; "
        "for x in apt-get dnf5 dnf yum apk; do if command -v \"$x\" >/dev/null; then printf 'MANAGER=%s\\n' \"$x\"; break; fi; done",timeout=10)
    fields={}
    for line in probe.log.splitlines():
        k,sep,v=line.partition("=");v=v.strip().strip("'\"")
        if sep and k in {"ID","VERSION_ID","VERSION_CODENAME","MANAGER","DISTRIB_ARCH"} and re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}",v):fields[k]=v
        if sep and k=="DISTRIB_TARGET" and re.fullmatch(r"[a-zA-Z0-9_-]{1,48}/[a-zA-Z0-9_-]{1,48}",v):fields[k]=v
    if not probe.success or "ID" not in fields or "MANAGER" not in fields:raise ValueError("无法识别 SSH 节点受管包类型")
    profile=SystemProfile(fields["ID"],fields.get("VERSION_ID",""),fields.get("VERSION_CODENAME",""),fields.get("DISTRIB_ARCH",plan.platform.arch),fields["MANAGER"],fields.get("DISTRIB_TARGET",""),fields.get("DISTRIB_ARCH",""))
    cfg=await sync_to_async(_issue)(plan,profile)
    if cfg is None:
        yield replace(plan,os_repo_manager="apt" if profile.package_manager=="apt-get" else "apk" if profile.package_manager=="apk" else "yum");return
    if cfg.format=="apk":
        from .apk_ssh import stage
        try:
            async with stage(ssh,cfg,plan.panel_ca_pem) as path:
                yield replace(plan,os_repo_manager="apk",os_repo_dir=path)
        finally:await sync_to_async(sessions.revoke_task)(plan.task_id)
        return
    label=secrets.token_hex(16)
    root="/run/tenon-osrepo-"+label
    staged=None;created=False
    try:
        # mktemp creates mode 0700 as the SSH user. Administrator-owned final directory is separately created exclusively.
        result=await ssh.conn.run("umask 077; mktemp -d /tmp/.tenon-osrepo.XXXXXXXXXXXX",check=True,timeout=10)
        staged=result.stdout.strip()
        if not re.fullmatch(r"/tmp/\.tenon-osrepo\.[A-Za-z0-9]{12}",staged):raise ValueError("无法验证 SSH 暂存目录")
        res=await ssh.run("os_repo_prepare",f"mkdir -m 0700 {root}",timeout=10)
        if not res.success:raise ValueError("无法创建包源目录")
        created=True
        for name,value in files(cfg,root,plan.panel_ca_pem).items():
            if PurePosixPath(name).name!=name:raise ValueError("无效文件名")
            res=await ssh.put_text(staged+"/"+name,value,mode=0o600)
            if not res.success:raise ValueError("无法写入暂存包源")
            mode="600" if name in ("auth.conf","tenon.repo") else "644"
            res=await ssh.run("os_repo_copy",f"install -m {mode} {staged}/{name} {root}/{name}",timeout=10)
            if not res.success:raise ValueError("无法交付受控包源")
        if cfg.format=="apt":
            if not (await ssh.run("os_repo_lists",f"mkdir -p {root}/lists/partial {root}/archives/partial",timeout=10)).success:raise ValueError("无法准备包索引目录")
        yield replace(plan,os_repo_manager=cfg.format,os_repo_dir=root)
    finally:
        try:await sync_to_async(sessions.revoke_task)(plan.task_id)
        finally:
            if created:await ssh.run("os_repo_release",f"rm -rf -- {root}",timeout=10)
            if staged and re.fullmatch(r"/tmp/\.tenon-osrepo\.[A-Za-z0-9]{12}",staged):await ssh.conn.run("rm -rf -- "+staged,timeout=10)
