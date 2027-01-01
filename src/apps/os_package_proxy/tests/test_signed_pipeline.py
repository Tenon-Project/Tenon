"""真实 OpenPGP、S3、发布代次与 HTTP 授权路径验收。"""
import hashlib
import os
from datetime import timedelta
from uuid import uuid4
from unittest.mock import patch

import pytest
from django.core.cache import cache
from django.test import Client
from django.utils import timezone
from src.apps.os_package_proxy.models import (
    RepoGroup,Repository,RepoGroupMembership,OsProxySession,OsArtifact,MetadataFileEntry,PackageIndexEntry,
)
from src.apps.os_package_proxy.services import catalog,pgp_signer,sessions,snapshots,storage
from src.apps.os_package_proxy.tasks import parse_index
from src.util.s3Utils import get_s3_client


@pytest.mark.django_db(transaction=True)
def test_signed_apt_to_cached_package(settings,monkeypatch) -> None:
    """上传对象→验签→解析→冻结→网关鉴权→下载→撤销，不经过生产。"""
    endpoint=os.environ.get("TENON_OS_REPO_TEST_S3","")
    if not endpoint:
        pytest.skip("需要隔离 S3")
    from datetime import datetime,UTC
    from email.utils import format_datetime
    from urllib.request import urlopen
    settings.S3={**settings.S3,"ENDPOINT":endpoint,"PUBLIC_ENDPOINT":"","SECURE":False,
                 "ACCESS_KEY":"fixture-access","SECRET_KEY":"fixture-password","BUCKET":"osrepo-"+uuid4().hex}
    bucket=settings.S3["BUCKET"]
    get_s3_client().make_bucket(bucket)
    group=RepoGroup.objects.create(group_id="apt-test",name="Apt test",os_family="debian")
    key,encrypted=pgp_signer.generate_keys("Tenon isolated acceptance")
    repo=Repository.objects.create(repo_slug="example",name="example",format="apt",repo_mode="hosted",
                                  gpg_public_key=key,encrypted_signing_key=encrypted,suites=["stable"])
    member=RepoGroupMembership.objects.create(group=group,repository=repo)
    data=b"tenon-package-fixture"*1000000
    sha=hashlib.sha256(data).hexdigest()
    path="pool/main/d/demo/demo_1_amd64.deb"
    pkg=(f"Package: demo\nVersion: 1\nArchitecture: amd64\nFilename: {path}\nSize: {len(data)}\nSHA256: {sha}\n\n").encode()
    h=hashlib.sha256(pkg).hexdigest()
    source="main/binary-amd64/Packages"
    raw=(f"Suite: stable\nDate: {format_datetime(datetime.now(UTC))}\nAcquire-By-Hash: yes\nSHA256:\n {h} {len(pkg)} {source}\n").encode()
    signature=pgp_signer.sign(raw,encrypted)
    clear=pgp_signer.sign(raw,encrypted,cleartext=True)
    assert pgp_signer.verified(raw,key,signature)==raw
    with pytest.raises(ValueError):
        pgp_signer.verified(raw+b"changed",key,signature)
    release=catalog.insert_release(repo,"dists/stable",{"InRelease":clear,"Release":raw,"Release.gpg":signature})
    meta=MetadataFileEntry.objects.get(release=release,relative_path="dists/stable/"+source)
    for content,checksum in ((pkg,h),(data,sha)):
        row=OsArtifact.objects.create(repository=repo,expected_sha256=checksum,size_bytes=len(content))
        first=storage.claim(row.pk)
        assert first.owner and not storage.claim(row.pk).owner
        storage.ingest(first,(content[i:i+65536] for i in range(0,len(content),65536)))
        row.refresh_from_db()
        assert row.status=="ready" and row.available_bytes==len(content)
    assert parse_index({"metadata":str(meta.pk)})["status"]=="parsed"
    assert PackageIndexEntry.objects.get(releases=release).relative_path==path
    frozen=snapshots.set_frozen(group.pk,True,actor="tester",revision=group.policy_revision)
    assert frozen.is_frozen
    member.refresh_from_db()
    token="task_"+__import__("secrets").token_urlsafe(32)
    d=hashlib.sha256(token.encode()).hexdigest()
    from src.apps.node_manager.models import Node
    from src.apps.user_manager.models import User
    node=Node.objects.create(name="signed-test-node",token_hash="testhash",token_salt="testsalt")
    actor=User.objects.create(userName="signed-test",realName="test",email="fixture@example.test",password="unused",passwordSalt="unused")
    OsProxySession.objects.create(group=group,node_id=str(node.pk),actor_id=str(actor.pk),task_id="fixture",token_digest=d,
                                  expires_at=timezone.now()+timedelta(minutes=3))
    cache.set(sessions.PREFIX+d,"task",timeout=180)
    monkeypatch.setenv("TENON_GATEWAY_INTERNAL_SECRET","isolated-gateway-fixture")
    client=Client()
    url="/api/os-package-proxy/internal/resolve-path"
    body={"format":"apt","repository":"example","authorization":"Bearer "+token,"path":path}
    args={"content_type":"application/json","HTTP_X_TENON_GATEWAY_SECRET":"isolated-gateway-fixture"}
    assert client.post(url,body,content_type="application/json").status_code==403
    rsp=client.post(url,body,**args)
    assert rsp.status_code==200, rsp.content
    result=rsp.json()["data"]
    assert result["sha256"]==sha
    with urlopen(result["url"],timeout=10) as download:
        assert hashlib.sha256(download.read()).hexdigest()==sha
    assert sessions.revoke_task("fixture")==1
    assert client.post(url,body,**args).status_code==401
