"""真实私有包上传、索引生成与组内离线预热回归。"""
import gzip
import hashlib
import io
import os
import tarfile
from uuid import uuid4
import pytest
from src.apps.os_package_proxy.models import RepoGroup,Repository,RepoGroupMembership,OsPreheatJob,OsArtifact
from src.apps.os_package_proxy.services import hosted,pgp_signer,preheats,cleanup,locks,storage,version_compare,preheat_resolver
from src.util.s3Utils import get_s3_client

def deb(name,depends=""):
    def control():
        f=io.BytesIO()
        with tarfile.open(fileobj=f,mode="w") as t:
            s=(f"Package: {name}\nVersion: 1.2\nArchitecture: amd64\nDescription: Test fixture\n"+
                (f"Depends: {depends}\n" if depends else "")).encode()
            info=tarfile.TarInfo("./control");info.size=len(s);t.addfile(info,io.BytesIO(s))
        return gzip.compress(f.getvalue(),mtime=0)
    def ar(n,b):
        return f"{n+'/':16}{0:<12}{0:<6}{0:<6}{'100644':8}{len(b):<10}".encode()+b"`\n"+b+(b"\n" if len(b)%2 else b"")
    empty=io.BytesIO()
    with tarfile.open(fileobj=empty,mode="w"):pass
    return b"!<arch>\n"+ar("debian-binary",b"2.0\n")+ar("control.tar.gz",control())+ar("data.tar.gz",gzip.compress(empty.getvalue(),mtime=0))

@pytest.mark.parametrize("fmt,a,b",[
  ("apt","1.0~rc1","1.0"),("apt","1:1","2:0"),("apt","1.01-1","1.2-1"),("yum","1.0~rc2-1","1.0-1"),
  ("yum","1.0-1","1.0^git-1"),("yum","1.0^git-1","1.0.1-1")])
def test_native_order(fmt,a,b):
    assert version_compare.compare(a,b,fmt)<0 and version_compare.compare(b,a,fmt)>0

def test_resolve_backtracks_without_weakening_version():
    C=preheat_resolver.Candidate
    graph=[C(uuid4(),"a","2",("b >= 2",),(),False,1),C(uuid4(),"a","1",("b >= 1",),(),False,1),
           C(uuid4(),"b","1",(),("virtual (= 1)",),True,1)]
    assert {p.name:p.version for p in preheat_resolver.solve(graph,["a","virtual"],"apt")}=={"a":"1","b":"1"}
    with pytest.raises(preheat_resolver.Unresolved):preheat_resolver.solve(graph,["a >= 2"],"apt")

@pytest.mark.django_db(transaction=True)
def test_two_hosted_packages_to_preheat(settings,monkeypatch):
    endpoint=os.environ.get("TENON_OS_REPO_TEST_S3","")
    if not endpoint:pytest.skip("需要隔离 S3")
    bucket="hosted-"+uuid4().hex
    settings.S3={**settings.S3,"ENDPOINT":endpoint,"PUBLIC_ENDPOINT":"","SECURE":False,
        "ACCESS_KEY":"fixture-access","SECRET_KEY":"fixture-password","BUCKET":bucket}
    get_s3_client().make_bucket(bucket)
    g=RepoGroup.objects.create(group_id="private",name="Private",os_family="debian")
    pub,private=pgp_signer.generate_keys("Private fixture")
    r=Repository.objects.create(repo_slug="fixture",name="Fixture",format="apt",repo_mode="hosted",suites=["stable"],
        components=["main"],architectures=["amd64"],gpg_public_key=pub,encrypted_signing_key=private)
    m=RepoGroupMembership.objects.create(group=g,repository=r)
    for name,dep in (("base",""),("demo","base (>= 1)")):
        content=deb(name,dep);sha=hashlib.sha256(content).hexdigest()
        u=hosted.begin(r.pk,"tester",name+".deb",len(content),sha)
        assert hosted.chunk(u.pk,"tester",0,content)
        assert not hosted.chunk(u.pk,"tester",0,content)
        with pytest.raises(type(u).DoesNotExist):hosted.chunk(u.pk,"other",0,content)
        assert hosted.finish(u.pk,"tester").status=="queued"
        assert hosted.process_upload({"upload":str(u.pk)})["status"]=="ready"
    assert len(hosted.build({"repository":str(r.pk)})["releases"])==1
    job=preheats.submit(g.pk,"x86_64","demo","tester","test-key")
    assert preheats.run({"job":str(job.pk)})["status"]=="ready"
    job.refresh_from_db()
    assert job.items.count()==2 and job.diagnostics["total_bytes"]>0
    from django.utils import timezone
    assert not cleanup.eligible(timezone.now()).filter(repository=r).exists()
    art=job.items.first().artifact
    assert locks.manual(art.pk,"one",True)
    assert not locks.manual(art.pk,"two",False)
    assert art.locks.count()==1
