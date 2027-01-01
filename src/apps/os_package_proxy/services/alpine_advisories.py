"""Alpine SecDB is advisory information, never an authorization to download a package."""
from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from uuid import UUID

import httpx
from django.db import transaction
from src.apps.core.outbound import transport
from src.apps.workers.task_queue import task_handler
from ..models import MetadataRelease, PackageAdvisoryEntry, Repository
from .apk_metadata import partitions

ORIGIN = "https://secdb.alpinelinux.org"
LIMIT = 8 * 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,159}\Z")
VERSION = re.compile(r"[0-9][A-Za-z0-9_.+~-]{0,127}\Z")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,15}\Z")

def feed_parts(release):
    repo = release.repository
    if repo.format != "apk" or repo.repo_mode != "proxy" or repo.apk_layout != "alpine" or ORIGIN not in repo.metadata_hosts or release.entry_key not in partitions(repo):
        raise ValueError("未授权 Alpine 公告数据源")
    branch,feed,arch = release.entry_key.split("/")
    if not re.fullmatch(r"v[0-9]{1,2}\.[0-9]{1,2}|edge",branch) or feed not in ("main","community"):
        raise ValueError("未知 Alpine 发行分支或频道")
    return branch,feed,arch

def read_feed(branch,feed):
    # No mirrors, credentials, arbitrary files, redirect or private-network targets.
    url = ORIGIN + "/" + branch + "/" + feed + ".json"
    target=transport.resolve_target(url)
    with transport.client_for(target, timeout=httpx.Timeout(15,connect=4)) as client:
        with client.stream("GET",url,headers={"Accept":"application/json","Accept-Encoding":"identity"}) as response:
            if response.status_code!=200:raise ValueError("Alpine 公告不可用")
            b=bytearray()
            for part in response.iter_raw(chunk_size=65536):
                if len(b)+len(part)>LIMIT:raise ValueError("公告数据过大")
                b.extend(part)
    return bytes(b)

def parse(body,branch,feed,arch,by_origin):
    if len(body)>LIMIT:raise ValueError("公告数据过大")
    data=json.loads(body)
    if not isinstance(data,dict) or data.get("distroversion")!=branch or data.get("reponame")!=feed or not isinstance(data.get("archs"),list) or arch not in data["archs"]:raise ValueError("Alpine 公告与分区不符")
    packages=data.get("packages")
    if not isinstance(packages,list) or len(packages)>30000:raise ValueError("Alpine 公告结构错误")
    total=0;seen=set()
    for pkg in packages:
        item=pkg.get("pkg") if isinstance(pkg,dict) else None
        if not isinstance(item,dict) or not isinstance(item.get("name"),str) or not NAME.fullmatch(item["name"]):raise ValueError("Alpine 公告包名错误")
        origin=item["name"]
        fixes=item.get("secfixes")
        if not isinstance(fixes,dict) or len(fixes)>2048:raise ValueError("Alpine 修复版本过多")
        for version,issues in fixes.items():
            if not isinstance(version,str) or not VERSION.fullmatch(version) or not isinstance(issues,list) or len(issues)>2048:raise ValueError("Alpine 修复数据错误")
            ids=sorted({s for s in issues if isinstance(s,str) and CVE.fullmatch(s)})
            if not ids or origin not in by_origin:continue
            aid="alpine:"+hashlib.sha256((origin+"\0"+version).encode()).hexdigest()
            if aid in seen:raise ValueError("Alpine 公告条目重复")
            seen.add(aid)
            fixed=[{"name":n,"version":version,"arch":arch} for n in sorted(by_origin[origin])]
            total+=len(fixed)
            if total>150000:raise ValueError("Alpine 公告映射超出限额")
            yield aid,ids,fixed

@task_handler("os_package_proxy:alpine_advisories")
def sync(payload):
    if set(payload)!={"release"}:raise ValueError("公告参数错误")
    release=MetadataRelease.objects.select_related("repository").get(pk=UUID(payload["release"]))
    if release.advisory_state=="ready":return {"state":"ready"}
    branch,feed,arch=feed_parts(release)
    try:
        body=read_feed(branch,feed);checksum=hashlib.sha256(body).hexdigest()
        by_origin=defaultdict(set)
        for origin,name in release.packages.values_list("source_package","package_name").iterator(chunk_size=512):
            by_origin[origin or name].add(name)
        rows=[PackageAdvisoryEntry(release=release,advisory_id=i,cve_ids=c,fixed_packages_json=f) for i,c,f in parse(body,branch,feed,arch,by_origin)]
        with transaction.atomic():
            Repository.objects.select_for_update().get(pk=release.repository_id)
            release=MetadataRelease.objects.select_for_update().select_related("repository").get(pk=release.pk)
            feed_parts(release)
            if release.advisory_state=="ready":return {"state":"ready"}
            if release.is_pinned: return {"state":"frozen"}
            PackageAdvisoryEntry.objects.bulk_create(rows,batch_size=100)
            release.advisory_state="ready";release.advisory_digest=checksum
            release.save(update_fields=["advisory_state","advisory_digest"])
        return {"state":"ready","advisories":len(rows)}
    except (ValueError,httpx.HTTPError):
        MetadataRelease.objects.filter(pk=release.pk,is_pinned=False,advisory_state="pending").update(advisory_state="unavailable")
        raise
