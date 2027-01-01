"""Worker 并发与正确性。性能用例仅在显式启用的独立 PostgreSQL / S3 上运行。"""
import contextlib
import hashlib
import http.client
import io
import json
import os
import resource
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from types import SimpleNamespace
from uuid import uuid4

import pytest
from django.db import connections
from django.utils import timezone
from src.apps.os_package_proxy.models import (CachePolicy,MetadataRelease,OsArtifact,OsPreheatItem,OsPreheatJob,OsPreheatSlot,
    PackageIndexEntry,RepoGroup,RepoGroupMembership,RepoMirror,Repository)
from src.apps.os_package_proxy.services import health,preheat_parallel as w
from src.util.s3Utils import get_s3_client

@pytest.fixture
def actor():
    from src.apps.permission_manager.models import PermissionGroup,UserGroupMembership
    from src.apps.permission_manager.services import PermissionSeedService
    from src.apps.user_manager.models import User
    PermissionSeedService().sync_tables()
    u=User.objects.create(userName="preheat-worker-fixture",realName="fixture",email="nobody@example.test",password="disabled",passwordSalt="unused",disable=False)
    UserGroupMembership.objects.create(user=u,group=PermissionGroup.objects.get(key="super_admin"))
    return u

def make(n,actor,fmt="apt",host_count=4):
    slug=uuid4().hex[:10]
    g=RepoGroup.objects.create(group_id="fixture-"+slug,name="fixture",os_family={"apt":"debian","yum":"rhel","apk":"alpine"}[fmt])
    job=job_for(g,actor)
    rows=[]; sources={};repos=[]
    for host in range(min(n,host_count)):
        r=Repository.objects.create(repo_slug=f"r-{slug}-{host}",name="fixture",format=fmt)
        RepoGroupMembership.objects.create(group=g,repository=r)
        m=RepoMirror.objects.create(repository=r,base_url=f"https://mirror-{host}.example")
        rel=MetadataRelease.objects.create(repository=r,entry_key="stable",content_sha256=hashlib.sha256(str(host).encode()).hexdigest(),
              expires_at=timezone.now()+timedelta(hours=1),upstream_mirror=m,is_current=True)
        repos.append((r,rel))
    for i in range(n):
        r,rel=repos[i%len(repos)]
        body=(i.to_bytes(2,"little")*524288)
        path=f"Packages/fixture-{i}."+{"apt":"deb","yum":"rpm","apk":"apk"}[fmt]
        sha=hashlib.sha256(body).hexdigest()
        p=PackageIndexEntry.objects.create(repository=r,release_partition=rel.entry_key,relative_path=path,package_name=f"fixture-{i}",
             expected_index_digest=sha,expected_sha256=sha,size_bytes=len(body),architecture="amd64",epoch_version_release="1")
        p.releases.add(rel)
        rows.append(p);sources[path]=body
    return job,rows,sources

def job_for(g,actor):
    return OsPreheatJob.objects.create(group=g,actor_id=str(actor.pk),idempotency_key=uuid4().hex,group_revision=g.policy_revision,
            architecture="amd64",packages_text="fixture")
def list_items(job,pkgs):
    w.materialize(job,[SimpleNamespace(row_id=r.pk) for r in pkgs])
    lookup={i.package_id:i for i in job.items.all()}
    return [lookup[r.pk] for r in pkgs]

@contextlib.contextmanager
def isolated_origin(sources,monkeypatch,delay=0):
    class Origin:
        lock=threading.Lock();requests=Counter();active=Counter();max_host=0;max_all=0
    s=Origin()
    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            path=self.path.lstrip("/");body=sources[path];h=self.headers["Host"]
            with s.lock:
                s.requests[path]+=1;s.active[h]+=1
                s.max_host=max(s.max_host,s.active[h]);s.max_all=max(s.max_all,sum(s.active.values()))
            try:
                self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers()
                for off in range(0,len(body),65536):
                    if delay:time.sleep(delay)
                    self.wfile.write(body[off:off+65536])
            finally:
                with s.lock:s.active[h]-=1
    server=ThreadingHTTPServer(("127.0.0.1",0),Endpoint);server.daemon_threads=True
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    @contextlib.contextmanager
    def fetch(mirror,route,**_kwargs):
        # 注入仅限 fixture 的网络边界；不改生产 URL、证书、DNS 或出站配置。
        w.on_host(mirror.base_url)
        with contextlib.closing(http.client.HTTPConnection(*server.server_address,timeout=10)) as client:
            client.request("GET","/"+route.relative_path,headers={"Host":mirror.base_url.split("//")[1]})
            with client.getresponse() as response:
                assert response.status==200
                yield SimpleNamespace(iter_raw=lambda chunk_size:iter(lambda:response.read(chunk_size),b""))
    with monkeypatch.context() as ctx:
        ctx.setattr(health,"fetch",fetch)
        try:yield s
        finally:server.shutdown();thread.join(2);server.server_close()

@pytest.fixture
def isolated_bucket(settings):
    endpoint=os.environ.get("TENON_OS_REPO_TEST_S3","")
    if not endpoint:pytest.skip("未指定独立 S3")
    if endpoint.split(":")[0] not in ("localhost","127.0.0.1"):pytest.fail("仅支持本地独立 S3")
    name="preheat-"+uuid4().hex
    settings.S3={**settings.S3,"ENDPOINT":endpoint,"PUBLIC_ENDPOINT":"","SECURE":False,
        "ACCESS_KEY":"fixture-access","SECRET_KEY":"fixture-password","BUCKET":name}
    c=get_s3_client();c.make_bucket(name)
    try:yield
    finally:
        for o in c.list_objects(name,recursive=True):c.remove_object(name,o.object_name)
        c.remove_bucket(name)

def submit_item(i):
    try:return w.download_item({"item":str(i.pk)})
    finally:connections.close_all()

@pytest.mark.django_db(transaction=True)
def test_global_origin_limits_rotation_cancellation_recovery(actor,monkeypatch):
    monkeypatch.setenv("TENON_OS_PREHEAT_GLOBAL","2");monkeypatch.setenv("TENON_OS_PREHEAT_PER_HOST","1")
    job,pkgs,_=make(4,actor,host_count=2)
    items=list_items(job,pkgs)
    a=w.claim(items[0].pk)
    with pytest.raises(w.Deferred):w.claim(items[2].pk)
    b=w.claim(items[1].pk)
    with pytest.raises(w.Deferred):w.Transfer(a,items[0].pk).host("https://mirror-1.example")
    second=job_for(job.group,actor);other=list_items(second,[pkgs[0]])[0]
    with pytest.raises(w.Deferred):w.claim(other.pk)
    job.status="cancelled";job.save(update_fields=["status"])
    with pytest.raises(w.Stopped):w.claim(items[3].pk)
    # 已开始的共享填充可以收尾；撤权或切换组策略不得继续。
    w.Transfer(a,items[0].pk).beat(64)
    actor.disable=True;actor.save(update_fields=["disable"])
    with pytest.raises(w.Stopped):w.Transfer(a,items[0].pk).beat(65)
    actor.disable=False;actor.save(update_fields=["disable"])
    OsPreheatItem.objects.filter(pk=items[0].pk).update(attempts=2)
    OsPreheatSlot.objects.filter(pk=a).update(expires_at=timezone.now()-timedelta(seconds=1))
    w.expire(timezone.now());items[0].refresh_from_db()
    assert items[0].status=="failed" and items[0].attempts==3
    assert list(OsPreheatSlot.objects.values_list("pk",flat=True))==[b]

@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("fmt",["apt","yum","apk"])
def test_single_read_shared_transfer_and_digests(fmt,actor,isolated_bucket,monkeypatch):
    job,pkgs,src=make(2,actor,fmt)
    if fmt=="apk":
        # 验证真正的 APK v2 包，首次下载时索引只有控制段摘要，没有整包 SHA256。
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from src.apps.os_package_proxy.tests.test_apk_contracts import parts
        from src.apps.os_package_proxy.services.apk_metadata import v2_index
        sk=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        keys=[{"name":"test-key.rsa.pub","pem":sk.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()}]
        for i,p in enumerate(pkgs):
            signed,body,q=parts(sk,content=("example"+str(i)).encode())
            (entry,)=v2_index(io.BytesIO(signed),keys);src[p.relative_path]=body
            p.repository.signing_public_keys_json=keys;p.repository.save(update_fields=["signing_public_keys_json"])
            p.expected_sha256="";p.expected_index_digest=q;p.digest_kind=entry.kind;p.package_name=entry.name;p.architecture=entry.arch
            p.epoch_version_release=entry.version;p.size_bytes=len(body);p.save()
    a=list_items(job,pkgs);second=job_for(job.group,actor);b=list_items(second,pkgs)
    with isolated_origin(src,monkeypatch) as origin:
        with ThreadPoolExecutor(max_workers=4) as ex:
            list(ex.map(submit_item,[*a,*b]))
        # 无论哪一组先取到许可，重复请求都必须复用已验证制品。
        for i in a+b:assert submit_item(i)["status"]=="ready"
        assert origin.requests==dict.fromkeys(src,1)
    for j in (job,second):
        assert w.tick(j,False)["status"]=="ready"
    for p in pkgs:
        p.refresh_from_db()
        assert p.expected_sha256==hashlib.sha256(src[p.relative_path]).hexdigest()
        assert OsArtifact.objects.filter(repository=p.repository,status="ready",size_bytes=len(src[p.relative_path])).count()==1

@pytest.mark.django_db(transaction=True)
def test_performance_matrix(actor,isolated_bucket,monkeypatch):
    if os.environ.get("TENON_OS_REPO_PREHEAT_BENCHMARK")!="1":pytest.skip("显式启用隔离性能测试")
    for workers in (1,2,4,8):
        monkeypatch.setenv("TENON_OS_PREHEAT_GLOBAL",str(workers));monkeypatch.setenv("TENON_OS_PREHEAT_PER_HOST","2")
        job,pkgs,src=make(16,actor);items=list_items(job,pkgs)
        with isolated_origin(src,monkeypatch,delay=.018) as origin:
            cpu=time.process_time();t=time.perf_counter()
            with ThreadPoolExecutor(max_workers=workers) as ex:
                pending=items[:]
                for _ in range(12):
                    rs=list(ex.map(submit_item,pending));pending=[i for i,r in zip(pending,rs) if r["status"]=="shared_or_limited"]
                    if not pending:break
                    time.sleep(.05)
            sec=time.perf_counter()-t;cpu=time.process_time()-cpu
            state=w.tick(job,False);assert state["ready"]==16 and state["status"]=="ready"
            assert origin.requests==dict.fromkeys(src,1)
            assert origin.max_host<=2 and origin.max_all<=workers
            print("PREHEAT_BENCH "+json.dumps(dict(workers=workers,per_host=2,seconds=round(sec,3),
                  throughput_MiB_s=round(16/sec,2),cpu_s=round(cpu,3),peak_RSS_native=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                  requests=sum(origin.requests.values()),duplicates=0,failures=0,peak_downloads=origin.max_all,peak_same_host=origin.max_host)),flush=True)
