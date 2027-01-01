"""Seed an isolated real Panel DB/object store with authenticated native-client fixtures; never runs against production."""
import base64
import contextlib
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

def main():
    url=urlsplit(os.environ.get("DATABASE_URL",""))
    if (url.hostname,url.port,url.path) not in {("host.docker.internal",19382,"/osrepo"),("127.0.0.1",19382,"/osrepo")}:
        raise SystemExit("仅允许指定独立数据库")
    sys.path.insert(0,"/app")
    import django
    django.setup()
    from django.db import connection
    from django.conf import settings
    from django.utils import timezone
    from src.apps.node_manager.models import Node
    from src.apps.user_manager.models import User
    from src.apps.os_package_proxy.models import RepoGroup,Repository,RepoGroupMembership,OsArtifact,MetadataFileEntry,PackageIndexEntry,RepoMirror
    from src.apps.os_package_proxy.services import storage,sessions,catalog,apk_catalog
    from src.apps.os_package_proxy.tasks import parse_index
    from src.util.s3Utils import get_s3_client,get_s3_bucket
    from unittest.mock import patch
    from types import SimpleNamespace
    with connection.cursor() as cur:
        cur.execute("select current_database()")
        assert cur.fetchone()[0]=="osrepo"
    if settings.S3["ENDPOINT"].split(":")[-1]!="19484" or not os.path.isfile("/.dockerenv"):
        raise SystemExit("需要隔离 Linux Worker 和指定的 RustFS")
    client=get_s3_client();bucket=get_s3_bucket()
    if not client.bucket_exists(bucket):client.make_bucket(bucket)
    output=Path("/new-fixture");kit=Path("/fixture");apkfix=Path("/apk-native")
    if (output/"leases.json").exists():raise SystemExit("不要覆盖已签发测试凭据")
    marker=uuid4().hex[:10]
    actor=User.objects.create(userName="http-fixture-"+marker,realName="http-fixture-"+marker,email=marker+"@example.test",password="not-a-login",passwordSalt=marker)
    node=Node.objects.create(name="offline-fixture-"+marker,token_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),token_salt=marker)
    info={}
    def ingest(repo,blob):
        h=hashlib.sha256(blob).hexdigest()
        a,_=OsArtifact.objects.get_or_create(repository=repo,expected_sha256=h,defaults={"size_bytes":len(blob)})
        t=storage.claim(a.pk)
        if t.owner:storage.ingest(t,[blob])
    for fmt,family in (("apt","debian"),("yum","rhel"),("alpine","alpine"),("openwrt","openwrt")):
        g=RepoGroup.objects.create(name="E2E "+fmt,group_id="test-"+fmt+"-"+marker,os_family=family)
        kind="apk" if fmt in ("alpine","openwrt") else fmt
        slug="test-"+fmt+"-"+marker;options=dict(architectures=["aarch64"] if fmt=="yum" else ["arm64","amd64"])
        if kind=="apk":
            legacy=fmt=="alpine"
            folder=apkfix/("alpine-keys" if legacy else "openwrt-keys")
            keys=[{"name":f.name,"pem":f.read_text()} for f in folder.iterdir() if f.suffix in (".pub",".pem")]
            options=dict(apk_layout="alpine" if legacy else "openwrt_target",apk_schema="v2" if legacy else "v3",
                allowed_branches=["v3.22" if legacy else "25.12.5"],allowed_arches=["aarch64" if legacy else "aarch64_generic"],
                allowed_feeds=["main"] if legacy else [],allowed_targets=[] if legacy else ["armsr/armv8"],
                signing_public_keys_json=keys,architectures=["aarch64" if legacy else "aarch64_generic"])
        else:options.update(suites=["stable"] if fmt=="apt" else [],components=["main"] if fmt=="apt" else [],
                            gpg_public_key=(kit/"repo-key.asc").read_text())
        r=Repository.objects.create(name="E2E "+fmt,repo_slug=slug,format=kind,repo_mode="proxy",metadata_ttl_seconds=3600,**options)
        m=RepoMirror.objects.create(repository=r,base_url="https://offline-origin.example")
        RepoGroupMembership.objects.create(group=g,repository=r)
        if kind=="apk":
            part="v3.22/main/aarch64" if legacy else "25.12.5/targets/armsr/armv8/packages"
            idx="APKINDEX.tar.gz" if legacy else "packages.adb"
            rel=catalog.insert_release(r,part,{idx:(apkfix/("Packages-v2.tar.gz" if legacy else idx)).read_bytes()},mirror=m)
            package="alpine-baselayout-data" if legacy else "6in4"
            p=rel.packages.get(package_name=package)
            @contextlib.contextmanager
            def offline(_mirror,route,**_):
                assert route.relative_path==p.relative_path
                body=(apkfix/p.relative_path.split("/")[-1]).read_bytes()
                yield SimpleNamespace(iter_raw=lambda chunk_size:(body[i:i+chunk_size] for i in range(0,len(body),chunk_size)))
            with patch("src.apps.os_package_proxy.services.health.fetch",offline):
                assert apk_catalog.fetch_package({"package":str(p.pk)})["status"]=="ready"
            p.refresh_from_db();info[fmt]={"package":package,"ver":p.epoch_version_release,"sha256":p.expected_sha256,
                "index":part+"/"+idx,"input":part.removesuffix("/aarch64") if legacy else part+"/"+idx}
        else:
            base=kit/fmt;part="dists/stable" if fmt=="apt" else "repodata"
            names=("InRelease","Release","Release.gpg") if fmt=="apt" else ("repomd.xml","repomd.xml.asc")
            rel=catalog.insert_release(r,part,{n:(base/part/n).read_bytes() for n in names},mirror=m)
            for mdata in rel.files.exclude(relative_path__contains="/by-hash/"):
                ingest(r,(base/mdata.relative_path).read_bytes())
            for meta in rel.files.filter(parse_status="pending").exclude(relative_path__contains="/by-hash/"):
                parse_index({"metadata":str(meta.pk)})
            p=rel.packages.get();ingest(r,(base/p.relative_path).read_bytes())
            info[fmt]={"package":p.package_name,"sha256":p.expected_sha256,"path":p.relative_path}
        s=sessions.issue_session(g,node=node,actor=str(actor.pk),task=marker+"-"+fmt,ttl=3600,repositories=(slug,))
        info[fmt].update(slug=slug,user=s.username,password=s.password,group=str(g.pk),task=marker+"-"+fmt)
        print("READY",fmt,"catalog",rel.packages.count(),"sha256",info[fmt]["sha256"],flush=True)
    os.umask(0o077)
    (output/"leases.json").write_text(json.dumps(info))
if __name__=="__main__":main()
