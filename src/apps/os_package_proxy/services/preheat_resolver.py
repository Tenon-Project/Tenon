"""从通过验签的组级发布代次中求解带版本条件与 Provides 的闭包。"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from functools import cmp_to_key
import re
from uuid import UUID
from .arch import RepoFormat,architecture
from .version_compare import compare
from src.apps.os_package_proxy.models import MetadataRelease, OsArtifact, PackageIndexEntry, RepoGroup


class Unresolved(ValueError):
    """无可满足的可信候选或超过有界求解预算。"""


@dataclass(frozen=True,slots=True)
class Need:
    name:str
    op:str=""
    version:str=""


def parse_need(text: str) -> Need:
    """解析 Debian 括号约束或 RPM capability（保留库符号括号）。"""
    text=text.strip()
    match=re.fullmatch(r"(.+?)\s+\((<<|<=|=|>=|>>)\s*([^()\s]+)\)",text)
    if not match:
        match=re.fullmatch(r"(.+?)\s+(<=|<|==|=|>=|>)\s+([^\s]+)",text)
    if not match:match=re.fullmatch(r"([a-zA-Z0-9_+:./-]+)(<=|>=|=|~|<|>)([^\s]+)",text)
    name,op,version=match.groups() if match else (text,"","")
    name=name.removesuffix(":native").removesuffix(":any")
    if not name or len(name)>512 or any(c.isspace() for c in name):
        raise Unresolved("不支持的依赖条件："+text[:100])
    return Need(name,op,version)


def satisfies(version: str,need: Need,fmt: RepoFormat) -> bool:
    if not need.op:return True
    if not version:return False
    if fmt=="apk" and need.op=="~":
        from .apk_version import compare as apk_compare
        return apk_compare(version,need.version,prefix=True)==0
    c=compare(version,need.version,fmt)
    return {"<<":c<0,"<":c<0,"<=":c<=0,"=":c==0,"==":c==0,">=":c>=0,">>":c>0,">":c>0}[need.op]


@dataclass(frozen=True,slots=True)
class Candidate:
    row_id:UUID
    name:str
    version:str
    requires:tuple[str,...]
    provides:tuple[str,...]
    cached:bool
    priority:int


def solve(candidates: list[Candidate], roots: list[str],fmt: RepoFormat) -> tuple[Candidate,...]:
    """有界回溯：多根约束相冲突时也尝试较低版本，不把缺包静默跳过。"""
    if not 1<=len(roots)<=1024 or len(candidates)>250000:
        raise Unresolved("请求超出求解预算")
    available:dict[str,list[tuple[Candidate,str,bool]]]=defaultdict(list)
    for c in candidates:
        available[c.name].append((c,c.version,True))
        for virtual in c.provides:
            v=parse_need(virtual)
            if v.name!=c.name:
                available[v.name].append((c,v.version,False))
    def rank(x,y):
        a,av,ar=x;b,bv,br=y
        if ar!=br:return int(br)-int(ar)
        if a.cached!=b.cached:return int(b.cached)-int(a.cached)
        cmp=-compare(a.version,b.version,fmt)
        return cmp or (a.priority>b.priority)-(a.priority<b.priority) or (str(a.row_id)>str(b.row_id))-(str(a.row_id)<str(b.row_id))
    # 显式栈避免深依赖图耗尽 Python 调用栈。
    state=[(tuple(roots),{})];steps=0;last=""
    while state:
        pending,selected=state.pop()
        while pending:
            steps+=1
            if steps>100000 or len(selected)>8192 or len(state)>1024:raise Unresolved("依赖闭包超出有界求解预算")
            raw,*rest=pending
            if fmt=="apk" and raw.startswith("!"):
                pending=tuple(rest);continue
            choices=[]
            done=False
            for branch in raw.split("|"):
                need=parse_need(branch)
                options=sorted((p for p in available.get(need.name,()) if satisfies(p[1],need,fmt)),key=cmp_to_key(rank))
                if any(selected.get(item.name)==item for item,_,_ in options):
                    done=True;break
                for item,_,_ in options:
                    if item.name not in selected and item not in choices:
                        choices.append(item)
            if done:
                pending=tuple(rest);continue
            if not choices:
                last=raw;break
            for item in reversed(choices[1:]):
                state.append((item.requires+tuple(rest),dict(selected,**{item.name:item})))
            item=choices[0]
            selected={**selected,item.name:item}
            pending=item.requires+tuple(rest)
        else:
            if fmt=="apk" and any(
                  selected.get(candidate.name)==candidate and satisfies(provided,need,"apk")
                  for owner in selected.values() for req in owner.requires if req.startswith("!")
                  for need in [parse_need(req[1:])] for candidate,provided,_ in available.get(need.name,()) if candidate!=owner):
                last="包间冲突";continue
            return tuple(selected.values())
    raise Unresolved("没有可满足的包或依赖："+last[:160])


def catalog_candidates(group: RepoGroup, machine: str) -> tuple[RepoFormat,list[Candidate]]:
    """每仓库只读所属组获准代次与目标平台；不跨组查找同名包。"""
    fmt:RepoFormat="apt" if group.os_family=="debian" else "apk" if group.os_family in ("alpine","openwrt") else "yum"
    arch=architecture(machine,fmt)
    result=[]
    for member in group.memberships.filter(enabled=True,repository__format=fmt).select_related("repository"):
        releases=MetadataRelease.objects.filter(repository=member.repository)
        releases=releases.filter(pk__in=member.pinned_releases_json.values()) if group.is_frozen else releases.filter(is_current=True)
        rows=PackageIndexEntry.objects.filter(releases__in=releases,repository=member.repository,
            architecture__in=(arch,"all" if fmt=="apt" else "noarch")).distinct().values_list(
                "pk","package_name","epoch_version_release","depends_json","provides_json","expected_sha256")
        cached=set(OsArtifact.objects.filter(repository=member.repository,status="ready").values_list("expected_sha256",flat=True))
        for pk,name,ver,req,prov,sha in rows.iterator(chunk_size=512):
            if len(result)>=250000:raise Unresolved("仓库索引超过解析预算")
            result.append(Candidate(pk,name,ver,tuple(req),tuple(prov),sha in cached,member.priority))
    return fmt,result
