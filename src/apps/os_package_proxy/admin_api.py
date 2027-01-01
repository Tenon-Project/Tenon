"""按动作区分权限的全局管理接口，凭证与持久加密字段从不返回。"""
from __future__ import annotations
from uuid import UUID
from urllib.parse import urlsplit
from django.core.exceptions import ObjectDoesNotExist
from django.db import IntegrityError,transaction
from django.db.models import Sum
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView
from src.apps.core.audit.actions import write_registered_audit
from src.apps.core.guard.contracts import GuardError
from src.apps.core.outbound import transport
from src.apps.core.outbound.credentials import encrypt_pair
from src.apps.core.outbound.proxy import proxy_endpoint
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_success
from .models import (CachePolicy,HostedPackageUpload,OsArtifact,OsPreheatJob,RepoGroup,RepoGroupMembership,
    RepoGroupRule,RepoMirror,Repository)
from .services import arch,cleanup,hosted,locks,pgp_signer,preheats,snapshots,storage
from .services.routing import checked_slug,components,RepoPath,upstream_path

def user(request):
    actor=get_user_id_from_request(request)
    if not actor:raise PermissionDenied()
    return str(actor)

def audit(request,action,identifier):
    write_registered_audit(action_id="os_package_proxy."+action,actor=int(user(request)),target_type="os_package_proxy",
        target_id=str(identifier),payload={"target":str(identifier)})

def checked(data,allowed,required=()):
    if not isinstance(data,dict) or set(data)-set(allowed) or set(required)-set(data):
        raise ValueError("无效请求字段")
    return data

def word(x,n=128):
    if not isinstance(x,str) or not x.strip() or len(x)>n or any(ord(c)<32 for c in x):raise ValueError("无效内容")
    return x.strip()

def seq(data,key,limit=32):
    value=data.get(key,[])
    if not isinstance(value,list) or len(value)>limit:raise ValueError("无效列表")
    return list(dict.fromkeys(word(v,255) for v in value))

def keyparts(items):
    if any(len(components(x))!=1 for x in items):raise ValueError("无效仓库分区")
    return items

def page(request,qs,fields):
    n=int(request.query_params.get("page",1));s=int(request.query_params.get("pageSize",50))
    if not 1<=n<=100000 or not 1<=s<=200:raise ValueError("分页无效")
    return {"total":qs.count(),"items":list(qs.values(*fields)[(n-1)*s:n*s])}

class Admin(APIView):
    def handle_exception(self, exc):
        if isinstance(exc,ObjectDoesNotExist):return Response({"code":"not_found"},status=404)
        if isinstance(exc,IntegrityError):return Response({"code":"conflict"},status=409)
        if isinstance(exc,(ValueError,TypeError,KeyError)):return Response({"code":"invalid_request"},status=400)
        if isinstance(exc,(GuardError,PermissionError)):return Response({"code":"denied"},status=403)
        return super().handle_exception(exc)

class Usage(Admin):
    @api_permission("os_package_proxy.read")
    def get(self,request):
        policy=CachePolicy.objects.filter(pk=1).first() or CachePolicy()
        from .services.transit import configured
        totals=OsArtifact.objects.filter(status="ready").aggregate(n=Sum("size_bytes"))
        return api_success(data={"used_bytes":totals["n"] or 0,"max_cache_bytes":policy.max_cache_bytes,
            "ready_artifacts":OsArtifact.objects.filter(status="ready").count(),"repositories":Repository.objects.count(),
            "transit_configured":configured(),"online_fallback_on_full":policy.online_fallback_on_full,"stale_if_error_max_seconds":policy.stale_if_error_max_seconds,
            "metadata_retention_generations":policy.metadata_retention_generations,"unused_days_threshold":policy.unused_days_threshold})

    @api_permission("os_package_proxy.configure")
    @transaction.atomic
    def patch(self,request):
        """Policy edits never delete artifacts or enable unsigned packages."""
        d=checked(request.data,("max_cache_bytes","online_fallback_on_full","stale_if_error_max_seconds","metadata_retention_generations","unused_days_threshold"))
        if not d:raise ValueError("请选择容量策略")
        p,_=CachePolicy.objects.get_or_create(pk=1);p=CachePolicy.objects.select_for_update().get(pk=p.pk)
        for k,v in d.items():
            if k=="online_fallback_on_full":
                from .services.transit import configured
                if type(v) is not bool or (v and not configured()):raise ValueError("需先配置隔离的临时中转卷")
            else:
                limits={"max_cache_bytes":(1,2**50),"stale_if_error_max_seconds":(0,604800),"metadata_retention_generations":(2,32),"unused_days_threshold":(1,3650)}
                lo,hi=limits[k]
                if type(v) is not int or not lo<=v<=hi:raise ValueError("容量策略超出范围")
            setattr(p,k,v)
        p.save(update_fields=tuple(d));audit(request,"configure",p.pk)
        return api_success(data={"updated":True})

class Repositories(Admin):
    @api_permission("os_package_proxy.read")
    def get(self,request):
        return api_success(data=page(request,Repository.objects.order_by("repo_slug"),("id","repo_slug","name","format",
            "repo_mode","suites","components","architectures","allowed_releasevers","allowed_basearches","gpgcheck","repo_gpgcheck","apk_schema","apk_layout","allowed_branches","allowed_arches","allowed_targets","allowed_feeds","allowed_kernels","signing_key_algorithm")))
    @api_permission("os_package_proxy.configure")
    def post(self,request):
        d=checked(request.data,("repo_slug","name","format","repo_mode","suites","components","architectures",
            "base_url","metadata_hosts","package_hosts","allowed_releasevers","allowed_basearches","gpg_public_key","group","apk_schema","apk_layout","allowed_branches","allowed_arches","allowed_targets","allowed_feeds","allowed_kernels","signing_public_keys_json"),
            ("repo_slug","name","format","repo_mode","architectures","group"))
        slug=checked_slug(word(d["repo_slug"],63)); fmt,mode=d["format"],d["repo_mode"]
        if fmt not in ("apt","yum","apk") or mode not in ("proxy","hosted"):raise ValueError
        fields={k:seq(d,k) for k in ("suites","components","architectures","allowed_releasevers","allowed_basearches","package_hosts","metadata_hosts")}
        if fmt=="apt" and (not fields["suites"] or mode=="hosted" and len(fields["components"])!=1):raise ValueError
        for k in ("components","allowed_releasevers"):keyparts(fields[k])
        keyparts([x for x in fields["suites"] if x not in ("/","./")])
        for k in ("architectures","allowed_basearches"):
            fields[k]=[arch.architecture(x,fmt) for x in fields[k]]
        if not fields["architectures"] or bool(fields["allowed_releasevers"])!=bool(fields["allowed_basearches"]):raise ValueError
        for k in ("metadata_hosts","package_hosts"):
            for h in fields[k]:
                transport.origin(h)
                p=urlsplit(h)
                if p.path not in ("","/") or p.query or p.fragment:raise ValueError
        apk_fields=("apk_layout","apk_schema","allowed_branches","allowed_arches","allowed_targets","allowed_feeds","allowed_kernels","signing_public_keys_json")
        if fmt!="apk" and any(k in d for k in apk_fields):raise ValueError("非 APK 仓库不接受 APK 配置")
        if fmt=="apk":
            from .services import apk_metadata,apk_hosted
            if "gpg_public_key" in d:raise ValueError("APK 不使用 OpenPGP")
            for k in apk_fields[2:-1]:fields[k]=seq(d,k)
            fields["apk_layout"]=d.get("apk_layout","alpine");fields["apk_schema"]=d.get("apk_schema","auto")
            test=Repository(format="apk",**fields)
            if not apk_metadata.partitions(test) or not apk_metadata.index_names(test):raise ValueError("APK 仓库分区不完整")
            keys=d.get("signing_public_keys_json",[])
            if keys:apk_metadata.named_keys(keys)
            if mode=="hosted":
                if fields["metadata_hosts"] or fields["package_hosts"]:raise ValueError
                first,private=apk_hosted.make_keys(slug,fields["apk_schema"]);keys=[first]+keys
            else:private=""
            parsed=apk_metadata.named_keys(keys)
            fields["signing_public_keys_json"]=keys
            from cryptography.hazmat.primitives.asymmetric import rsa
            fields["signing_key_algorithm"]="apk_rsa_pem" if isinstance(next(iter(parsed.values())),rsa.RSAPublicKey) else "apk_ecdsa_p256"
            public=""
        elif mode=="hosted":
            if fields["metadata_hosts"] or fields["package_hosts"] or "gpg_public_key" in d:raise ValueError
            public,private=pgp_signer.generate_keys(slug)
        else:
            public=d.get("gpg_public_key","");private=""
            if not public.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----") or len(public)>512*1024:raise ValueError
        with transaction.atomic():
            g=RepoGroup.objects.select_for_update().get(pk=UUID(d["group"]))
            if g.is_frozen or g.os_family!=("debian" if fmt=="apt" else "rhel" if fmt=="yum" else "alpine" if fields["apk_layout"]=="alpine" else "openwrt"):raise ValueError
            r=Repository.objects.create(repo_slug=slug,name=word(d["name"]),format=fmt,repo_mode=mode,**fields,
                gpg_public_key=public,encrypted_signing_key=private,use_path_variables=bool(fields["allowed_releasevers"]))
            if "base_url" in d:
                if mode!="proxy":raise ValueError("托管仓库不使用上游")
                upstream=word(d["base_url"],2048);route=RepoPath("","test",(r.allowed_releasevers or [""])[0],(r.allowed_basearches or [""])[0])
                if transport.origin(upstream_path(upstream,route)) not in {transport.origin(h) for h in r.metadata_hosts}:raise ValueError("上游未登记")
                RepoMirror.objects.create(repository=r,base_url=upstream)
            RepoGroupMembership.objects.create(repository=r,group=g);audit(request,"configure",r.pk)
        return api_success(data={"id":str(r.pk),"repo_slug":slug,"public_key":public,"signing_public_keys":r.signing_public_keys_json})

class GroupOptions(Admin):
    @api_permission("os_package_proxy.configure")
    @transaction.atomic
    def post(self,request):
        d=checked(request.data,("group_id","name","os_family"),("group_id","name","os_family"))
        if d["os_family"] not in ("debian","rhel","alpine","openwrt"):raise ValueError
        g=RepoGroup.objects.create(group_id=checked_slug(d["group_id"]),name=word(d["name"]),os_family=d["os_family"],enabled=False)
        audit(request,"configure",g.pk);return api_success(data={"id":str(g.pk),"group_id":g.group_id})

    @api_permission("os_package_proxy.configure")
    @transaction.atomic
    def patch(self,request):
        d=checked(request.data,("id","enabled","revision"),("id","enabled","revision"))
        g=RepoGroup.objects.select_for_update().get(pk=UUID(d["id"]))
        if g.policy_revision!=d["revision"] or type(d["enabled"]) is not bool:raise ValueError
        if d["enabled"] and (not g.memberships.filter(enabled=True).exists() or g.memberships.filter(enabled=True,repository__gpg_public_key="").exclude(repository__format="apk").exists() or g.memberships.filter(enabled=True,repository__format="apk",repository__signing_public_keys_json=[]).exists()):
            raise ValueError("仓库缺少受信公钥")
        g.enabled=d["enabled"];g.policy_revision+=1;g.save(update_fields=("enabled","policy_revision"));audit(request,"configure",g.pk)
        return api_success(data={"enabled":g.enabled,"policy_revision":g.policy_revision})

class Rules(Admin):
    @api_permission("os_package_proxy.read")
    def get(self,request,group):
        return api_success(data=page(request,RepoGroupRule.objects.filter(group_id=group).order_by("priority","pk"),
            ("id","linux_id","version_pattern","package_manager","architecture","priority","enabled")))

    @api_permission("os_package_proxy.configure")
    @transaction.atomic
    def post(self,request,group):
        import re
        d=checked(request.data,("id","linux_id","version_pattern","package_manager","architecture","priority","enabled","revision"),("revision",))
        g=RepoGroup.objects.select_for_update().get(pk=group)
        if g.policy_revision!=d["revision"]:raise ValueError("仓库组版本已变化")
        row=RepoGroupRule.objects.select_for_update().get(group=g,pk=UUID(d["id"])) if "id" in d else RepoGroupRule(group=g)
        for key,pattern in (("linux_id",r"[a-z0-9_.-]{0,64}"),("version_pattern",r"(?:[A-Za-z0-9_.-]{1,63}\*?)?")):
            v=d.get(key,getattr(row,key))
            if not isinstance(v,str) or not re.fullmatch(pattern,v):raise ValueError("匹配条件无效")
            setattr(row,key,v)
        fmt="apt" if g.os_family=="debian" else "yum" if g.os_family=="rhel" else "apk"
        pm=d.get("package_manager",row.package_manager)
        if pm and pm not in (("apt","apt-get") if fmt=="apt" else ("apk",) if fmt=="apk" else ("dnf","dnf5","yum")):raise ValueError("包管理器不匹配")
        row.package_manager=pm
        a=d.get("architecture",row.architecture)
        row.architecture=arch.architecture(a,fmt) if a else ""
        n=d.get("priority",row.priority);on=d.get("enabled",row.enabled)
        if type(n) is not int or not 1<=n<=65535 or type(on) is not bool:raise ValueError("规则优先级或状态无效")
        row.priority=n;row.enabled=on;row.save()
        g.policy_revision+=1;g.save(update_fields=("policy_revision",));audit(request,"configure",g.pk)
        return api_success(data={"id":str(row.pk),"revision":g.policy_revision})

class RepoConfig(Admin):
    @api_permission("os_package_proxy.configure")
    @transaction.atomic
    def patch(self,request,repo):
        d=checked(request.data,("gpg_public_key","signing_public_keys_json"));key=d.get("gpg_public_key")
        r=Repository.objects.select_for_update().get(pk=repo,repo_mode="proxy")
        if r.memberships.filter(group__enabled=True).exists():raise ValueError("启用中的仓库不能变更信任")
        if r.format=="apk":
            from .services.apk_metadata import named_keys
            if "gpg_public_key" in d or r.releases.exists():raise ValueError("已发布的信任变更需另建仓库")
            keys=d.get("signing_public_keys_json");named_keys(keys);r.signing_public_keys_json=keys
            r.save(update_fields=("signing_public_keys_json",));audit(request,"configure",r.pk)
            return api_success(data={"configured":True})
        from pgpy import PGPKey
        if not isinstance(key,str) or len(key)>512*1024 or not key.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----") or not PGPKey.from_blob(key)[0].is_public:raise ValueError
        if r.releases.exists():raise ValueError("已有签名代次，需要单独的受信仓库切换")
        r.gpg_public_key=key;r.save(update_fields=("gpg_public_key",));audit(request,"configure",r.pk)
        return api_success(data={"configured":True})

class Mirrors(Admin):
    @api_permission("os_package_proxy.read")
    def get(self,request,repo):
        return api_success(data=page(request,RepoMirror.objects.filter(repository_id=repo).order_by("priority","pk"),
            ("id","base_url","priority","enabled","proxy_url","has_proxy_credentials","has_credentials","health_status","latency_ms","download_bps")))
    @api_permission("os_package_proxy.configure")
    @transaction.atomic
    def post(self,request,repo):
        d=checked(request.data,("base_url","proxy_url","id","username","secret","proxy_username","proxy_secret","enabled"))
        r=Repository.objects.select_for_update().get(pk=repo,repo_mode="proxy")
        m=RepoMirror.objects.select_for_update().get(pk=d["id"],repository=r) if "id" in d else RepoMirror(repository=r)
        url=d.get("base_url",m.base_url)
        route=RepoPath("","repodata/repomd.xml",(r.allowed_releasevers or [""])[0],(r.allowed_basearches or [""])[0])
        base=transport.origin(upstream_path(url,route))
        if base not in {transport.origin(v) for v in r.metadata_hosts}:raise ValueError
        if m.pk and m.base_url and transport.origin(m.base_url)!=base and m.has_credentials:raise ValueError
        m.base_url=url
        if "proxy_url" in d:
            p=d["proxy_url"]
            if p:proxy_endpoint(p)
            if p!=m.proxy_url:m.encrypted_proxy_credentials="";m.has_proxy_credentials=False
            m.proxy_url=p
        for u,p,field,label,domain in (("username","secret","encrypted_credentials","has_credentials","os_repo_mirror_credential"),
                ("proxy_username","proxy_secret","encrypted_proxy_credentials","has_proxy_credentials","os_repo_proxy_credential")):
            if p in d or u in d:
                if p not in d or u not in d or len(d[p])>1024 or len(d[u])>128 or u.startswith("proxy") and not m.proxy_url:raise ValueError
                secret=encrypt_pair(domain,(d[u],d[p]));setattr(m,field,secret);setattr(m,label,bool(secret))
        if "enabled" in d:
            if type(d["enabled"]) is not bool:raise ValueError
            m.enabled=d["enabled"]
        m.save();audit(request,"configure",m.pk);return api_success(data={"id":str(m.pk)})

class Freeze(Admin):
    @api_permission("os_package_proxy.freeze")
    def post(self,request,group):
        d=checked(request.data,("frozen","revision","note"),("frozen","revision"))
        if type(d["frozen"]) is not bool or type(d["revision"]) is not int:raise ValueError
        g=snapshots.set_frozen(group,d["frozen"],actor=user(request),note=d.get("note",""),revision=d["revision"])
        audit(request,"freeze",group);return api_success(data={"is_frozen":g.is_frozen,"policy_revision":g.policy_revision})

class Artifacts(Admin):
    @api_permission("os_package_proxy.read")
    def get(self,request):
        qs=OsArtifact.objects.select_related("repository")
        q=request.query_params.get("q","")[:128]
        if q:qs=qs.filter(expected_sha256__startswith=q)
        return api_success(data=page(request,qs.order_by("repository__repo_slug","expected_sha256"),
            ("id","repository__repo_slug","expected_sha256","size_bytes","status","available_bytes")))

class Lock(Admin):
    @api_permission("os_package_proxy.lock")
    def post(self,request,artifact):
        d=checked(request.data,("locked",),("locked",))
        if type(d["locked"]) is not bool:raise ValueError
        changed=locks.manual(artifact,user(request),d["locked"]);audit(request,"lock",artifact)
        return api_success(data={"changed":changed})

class Clean(Admin):
    @api_permission("os_package_proxy.cleanup")
    def post(self,request):
        d=checked(request.data,("target_free_bytes","idempotency_key"),("target_free_bytes","idempotency_key"))
        r=cleanup.request_cleanup(int(user(request)),d["target_free_bytes"],request.headers.get("X-Guard-Receipt",""),d["idempotency_key"])
        audit(request,"cleanup",r.get("guard_id",""));return api_success(data=r)

class Preheats(Admin):
    @api_permission("os_package_proxy.read")
    def get(self,request):
        results=page(request,OsPreheatJob.objects.order_by("-created_at"),
            ("id","actor_id","group__group_id","architecture","status","diagnostics","created_at"))
        actor=user(request)
        for row in results["items"]:
            row["can_cancel"]=row.pop("actor_id")==actor and row["status"] in ("queued","indexing","downloading")
        return api_success(data=results)
    @api_permission("os_package_proxy.preheat")
    def post(self,request):
        d=checked(request.data,("group","architecture","packages_text","idempotency_key"),("group","architecture","packages_text","idempotency_key"))
        job=preheats.submit(UUID(d["group"]),d["architecture"],d["packages_text"],user(request),d["idempotency_key"])
        audit(request,"preheat",job.pk);return api_success(data={"id":str(job.pk),"status":job.status})

class PreheatCancel(Admin):
    @api_permission("os_package_proxy.preheat")
    @transaction.atomic
    def post(self,request,uid):
        checked(request.data,(),())
        job=OsPreheatJob.objects.select_for_update().get(pk=uid,actor_id=user(request))
        if job.status not in ("ready","failed","cancelled"):
            job.status="cancelled";job.save(update_fields=("status",))
            job.items.filter(status__in=("queued","downloading")).update(status="cancelled")
            audit(request,"preheat",job.pk)
        return api_success(data={"id":str(job.pk),"status":job.status})

class Uploads(Admin):
    @api_permission("os_package_proxy.upload_hosted")
    def post(self,request,repo):
        d=checked(request.data,("filename","size_bytes","sha256"),("filename","size_bytes","sha256"))
        row=hosted.begin(repo,user(request),d["filename"],d["size_bytes"],d["sha256"])
        audit(request,"upload_hosted",row.pk);return api_success(data={"id":str(row.pk),"part_size":storage.PART})

class Upload(Admin):
    @api_permission("os_package_proxy.upload_hosted")
    def put(self,request,uid,position):
        if request.content_type!="application/octet-stream" or not 0<int(request.META.get("CONTENT_LENGTH",0))<=storage.PART:raise ValueError
        data=request.stream.read(storage.PART+1)
        if len(data)>storage.PART:raise ValueError
        return api_success(data={"created":hosted.chunk(uid,user(request),position,data)})
    @api_permission("os_package_proxy.upload_hosted")
    def post(self,request,uid):
        row=hosted.finish(uid,user(request));return api_success(data={"id":str(uid),"status":row.status})
    @api_permission("os_package_proxy.upload_hosted")
    def get(self,request,uid):
        row=HostedPackageUpload.objects.get(pk=uid,actor_id=user(request))
        return api_success(data={"id":str(uid),"status":row.status,"parts":list(row.parts.filter(ready=True).order_by("position").values_list("position",flat=True))})

class Nodes(Admin):
    @api_permission("os_package_proxy.read")
    def get(self, request):
        from src.apps.core.authz.resource import default_resource_authz_service
        from src.apps.node_manager.models import Node
        from src.apps.user_manager.models import User
        actor = User.objects.get(pk=user(request), disable=False)
        base = Node.objects.filter(delete_state=Node.DeleteState.NONE)
        qs = default_resource_authz_service.filter_nodes(actor, "node.view", base).order_by("name", "uuid")
        return api_success(data=page(request, qs, ("uuid", "name", "noderepobinding__config_state")))

class NodeActions(Admin):
    def subject(self,request,uid):
        from src.apps.node_manager.models import Node
        from src.apps.user_manager.models import User
        return Node.objects.get(pk=uid), User.objects.get(pk=user(request),disable=False)

    @api_permission("os_package_proxy.read")
    def get(self,request,uid):
        from .services.node_bindings import status
        return api_success(data=status(*self.subject(request,uid)))

    @api_permission("os_package_proxy.node_bind")
    def post(self,request,uid):
        from .services import node_bindings
        node,actor=self.subject(request,uid)
        d=checked(request.data,("action","group"),("action",))
        if d["action"]=="restore":result=node_bindings.restore(node,actor)
        elif d["action"] in ("apply","rotate"):
            result=node_bindings.apply(node,actor,d.get("group"),rotate=d["action"]=="rotate")
        else:raise ValueError
        audit(request,"node_bind",uid);return api_success(data=result)

class Advisory(NodeActions):
    @api_permission("os_package_proxy.read")
    def get(self,request,uid):
        from .services.patch_advisor import assess
        return api_success(data=assess(*self.subject(request,uid)))

    @api_permission("os_package_proxy.preheat")
    def post(self,request,uid):
        from .services.patch_advisor import preheat
        d=checked(request.data,("idempotency_key","security_only"),("idempotency_key",))
        flag=d.get("security_only",True)
        if type(flag) is not bool:raise ValueError
        job=preheat(*self.subject(request,uid),d["idempotency_key"],flag)
        audit(request,"preheat",job.pk);return api_success(data={"id":str(job.pk),"status":job.status})
