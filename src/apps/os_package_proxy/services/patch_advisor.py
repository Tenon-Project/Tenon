"""基于该节点获授权的仓库代次与最近软件清单进行离线补丁评估。"""
from __future__ import annotations
from functools import cmp_to_key
from src.apps.node_manager.models import NodePackageSnapshot,PatchBaseline
from src.apps.os_package_proxy.models import MetadataRelease,PackageAdvisoryEntry,PackageIndexEntry,NodeRepoBinding
from . import node_bindings,preheats
from .arch import architecture
from .version_compare import compare

def assess(node,actor):
    node_bindings.check(actor,node,"node.view");p=node_bindings.profile_for(node)
    bind=NodeRepoBinding.objects.filter(node=node,config_state="active").select_related("group").first()
    g=bind.group if bind else node_bindings.group_for(node)
    if not g.enabled:raise ValueError("组未启用")
    fmt="apt" if g.os_family=="debian" else "apk" if g.os_family in ("alpine","openwrt") else "yum";arch=architecture(p.openwrt_arch or p.architecture,fmt)
    snap=NodePackageSnapshot.objects.filter(node=node,is_current=True).order_by("-collected_at").first()
    if not snap:return {"group":str(g.pk),"arch":arch,"state":"no_inventory","items":[]}
    records=snap.packages
    if not isinstance(records,list) or len(records)>100000:raise ValueError("清单超过评估预算")
    installed={str(row["name"]):str(row["version"]) for row in records if isinstance(row,dict) and row.get("name") and row.get("version")}
    published=[]
    for member in g.memberships.filter(enabled=True):
        rel=MetadataRelease.objects.filter(repository=member.repository)
        rel=rel.filter(pk__in=member.pinned_releases_json.values()) if g.is_frozen else rel.filter(is_current=True)
        published.extend(rel.values_list("pk",flat=True))
    names=list(installed); newest={};security={};cves={}
    for off in range(0,len(names),500):
        for name,version,sec in PackageIndexEntry.objects.filter(releases__in=published,package_name__in=names[off:off+500],
            architecture__in=(arch,"all" if fmt=="apt" else "noarch")).values_list("package_name","epoch_version_release","is_security_update").iterator(chunk_size=512):
            if compare(version,installed[name],fmt)<=0:continue
            if name not in newest or compare(version,newest[name],fmt)>0:newest[name]=version
            security[name]=security.get(name,False) or sec
    for cve,fixed in PackageAdvisoryEntry.objects.filter(release_id__in=published).values_list("cve_ids","fixed_packages_json").iterator(chunk_size=256):
        for item in fixed:
            key=item.get("name");ver=item.get("version") or item.get("evr")
            if key in newest and ver and item.get("arch",arch) in (arch,"noarch","all") and compare(installed[key],ver,fmt)<0 and compare(newest[key],ver,fmt)>=0:
                cves.setdefault(key,set()).update(cve);security[key]=True
    baselines=PatchBaseline.objects.filter(enabled=True)
    required={}
    tags=set(node.tags.values_list("id",flat=True))
    for b in baselines:
        if b.platform and b.platform!=p.os_family or b.package_manager and b.package_manager!=p.package_manager:continue
        if b.target_group_ids and str(node.group_id) not in {str(v) for v in b.target_group_ids}:continue
        if b.required_tags and not set(map(str,b.required_tags))<={str(t) for t in tags}:continue
        for x in b.required_packages:
            if not isinstance(x,dict):continue
            name=x.get("name");minimum=x.get("min_version") or x.get("minimum_version")
            if name in newest and minimum and compare(installed[name],minimum,fmt)<0:required.setdefault(name,[]).append(str(b.pk))
    return {"group":str(g.pk),"arch":arch,"state":"incomplete" if snap.truncated else "ready","snapshot":str(snap.pk),
        "advisory_coverage":list(MetadataRelease.objects.filter(pk__in=published,repository__apk_layout="alpine",repository__format="apk").values("entry_key","advisory_state")),
        "items":[{"name":k,"installed":installed[k],"available":v,"security":security.get(k,False),
            "kernel_lock":g.os_family=="openwrt" and k.startswith("kmod-"),"cves":sorted(cves.get(k,())),"baselines":required.get(k,[])} for k,v in sorted(newest.items())]}

def preheat(node,actor,key,security_only:bool=True):
    result=assess(node,actor)
    if result["state"]!="ready":raise ValueError("节点清单不完整")
    items=[i for i in result["items"] if not security_only or i["security"] or i["baselines"]]
    if not items:raise ValueError("没有待预热的更新")
    from uuid import UUID
    return preheats.submit(UUID(result["group"]),result["arch"],"\n".join(i["name"]+" = "+i["available"] for i in items),str(actor.pk),key)
