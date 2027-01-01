import base64
import hashlib
import io
import json
from types import SimpleNamespace as NS
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding,rsa
from src.apps.os_package_proxy.services import alpine_advisories as sec,apk_hosted as hosted,apk_metadata as apk,apk_version as versions

@pytest.fixture(scope="module")
def key():
    sk=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    pub=sk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return sk,[{"name":"test-key.rsa.pub","pem":pub}]

def sign(sk,body):
    sig=sk.sign(body,padding.PKCS1v15(),hashes.SHA256())
    return hosted._tar([(".SIGN.RSA256.test-key.rsa.pub",sig)],segment=True)+body

def parts(sk, *, content=b"hello", qtag="Q1"):
    data=hosted._tar([("result",content)])
    info=("pkgname = test\npkgver = 1.0-r0\narch = noarch\n"
          +"datahash = "+hashlib.sha256(data).hexdigest()+"\n")
    ctrl=hosted._tar([(".PKGINFO",info.encode())],segment=True)
    q=qtag+base64.b64encode(hashlib.new("sha1" if qtag=="Q1" else "sha256",ctrl).digest()).decode()
    item=sign(sk,ctrl)+data
    idx=sign(sk,hosted._tar([("APKINDEX",f"C:{q}\nP:test\nV:1.0-r0\nA:aarch64\nS:{len(item)}\no:source-test\n".encode())]))
    return idx,item,q

@pytest.mark.parametrize("qtag",["Q1","Q2"])
def test_index_content_and_quarantine_compatible(key,qtag):
    sk,public=key
    index,body,q=parts(sk,qtag=qtag)
    (entry,)=apk.v2_index(io.BytesIO(index),public)
    assert (entry.origin,entry.checksum,entry.filename)==("source-test",q,"test-1.0-r0.apk")
    assert apk.v2_package(io.BytesIO(body),public,entry).arch=="noarch"
    with pytest.raises(ValueError):apk.v2_package(io.BytesIO(body[:-1]),public,entry)
    another,_=parts(sk,content=b"different")[:2]
    with pytest.raises(ValueError):apk.v2_package(io.BytesIO(another),public,entry)

def test_wrong_signer_and_unverified_payload_not_accepted(key):
    sk,public=key
    different=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    index,_,_=parts(different)
    with pytest.raises(ValueError):list(apk.v2_index(io.BytesIO(index),public))
    old=hosted._tar([("result",b"old")])
    hdr=hosted._tar([(".PKGINFO",("pkgname = test\npkgver = 1-r0\narch = noarch\ndatahash = "+hashlib.sha256(old).hexdigest()+"\n").encode())],segment=True)
    with pytest.raises(ValueError,match="载荷摘要"):apk.v2_package(io.BytesIO(sign(sk,hdr)+hosted._tar([("result",b"new")])),public)

@pytest.mark.parametrize(("a","b","relation"),[("1.0_alpha1","1.0",-1),("1.0-r2","1.0-r10",-1),("1.0","1.0",0),("1.0_p1","1.0",1)])
def test_apk_order(a,b,relation):
    assert versions.compare(a,b)==relation

def test_openwrt_whitelist_partitions():
    p=NS(apk_layout="openwrt_target",allowed_branches=["25.12.5"],allowed_arches=["aarch64_generic"],
         allowed_feeds=[],allowed_targets=["armsr/armv8"],allowed_kernels=["6.12.94-1-abcdef"])
    assert apk.partitions(p)=={"25.12.5/targets/armsr/armv8/packages","25.12.5/targets/armsr/armv8/kmods/6.12.94-1-abcdef"}
    p.allowed_targets=["other"];
    with pytest.raises(ValueError):apk.partitions(p)

def test_advisories_map_source_to_only_published_subpackages():
    d={"distroversion":"v3.22","reponame":"main","archs":["aarch64"],"packages":[{"pkg":{"name":"openssl","secfixes":{"1.2-r2":["CVE-2025-12345","ref"]}}}]}
    rows=list(sec.parse(json.dumps(d).encode(),"v3.22","main","aarch64",{"openssl":{"libcrypto3"}}))
    assert len(rows)==1 and rows[0][1:]==(["CVE-2025-12345"],[{"name":"libcrypto3","version":"1.2-r2","arch":"aarch64"}])
    with pytest.raises(ValueError):list(sec.parse(json.dumps(d).encode(),"v3.21","main","aarch64",{}))
