"""Build signed hosted APK indexes without executing or rewriting package contents."""
from __future__ import annotations
import base64
import gzip
import hashlib
import io
import os
import shutil
import tarfile
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,padding,rsa
from . import apk_metadata as apk, apk_native
from .pgp_signer import _cipher
from . import storage
from ..models import HostedPackage

def make_keys(slug,schema):
    if schema not in ("v2","v3"):raise ValueError("Hosted APK 须明确选择 v2 或 v3")
    key=rsa.generate_private_key(public_exponent=65537,key_size=4096) if schema=="v2" else ec.generate_private_key(ec.SECP256R1())
    pem=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    secret=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    return {"name":"tenon-"+slug+(".rsa.pub" if schema=="v2" else ".pem"),"pem":pem},_cipher().encrypt(secret)

def _tar(entries,segment=False):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as t:
        for name,data in entries:
            info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o644
            t.addfile(info,io.BytesIO(data))
        end=t.offset
    return gzip.compress(out.getvalue()[:end] if segment else out.getvalue(),mtime=0)

def _line(val):
    if not isinstance(val,str) or any(ord(c)<32 for c in val) or len(val)>65536:raise ValueError("无效 APK 索引字段")
    return val

def signed_v2(rows,repo):
    out=io.BytesIO()
    for hp in rows:
        values=hp.parsed_headers
        d={"P":hp.package_name,"V":hp.epoch_version_release,"A":hp.architecture,"S":str(hp.artifact.size_bytes),"I":str(values.get("installed_size",hp.artifact.size_bytes)),"C":values["index_digest"],
           "T":hp.package_name,"L":values.get("license","UNKNOWN"),"D":" ".join(values["requires"]),"p":" ".join(values["provides"])}
        for k,v in d.items():
            if v:out.write((k+":"+_line(v)+"\n").encode())
        out.write(b"\n")
        if out.tell()>apk.MAX_INDEX:raise ValueError("托管 APK 索引过大")
    body=_tar([("DESCRIPTION",b"Tenon\n"),("APKINDEX",out.getvalue())])
    private=serialization.load_pem_private_key(_cipher().decrypt(repo.encrypted_signing_key),password=None)
    if not isinstance(private,rsa.RSAPrivateKey):raise ValueError("签名密钥类型错误")
    # The algorithm tag is RSA256 for SHA-256; plain RSA means SHA-1 in apk v2.
    signature=private.sign(body,padding.PKCS1v15(),hashes.SHA256())
    return _tar([(".SIGN.RSA256.tenon-"+repo.repo_slug+".rsa.pub",signature)],segment=True)+body

def parse_upload(repo,src):
    keys=repo.signing_public_keys_json
    if repo.apk_schema=="v2":p=apk.v2_package(src,keys)
    elif repo.apk_schema=="v3":
        with apk_native.workspace(keys) as root:
            file=root/"upload.apk"
            with file.open("xb") as dst:shutil.copyfileobj(src,dst,65536)
            apk_native.run(root,["verify",str(file)])
            info=apk_native.run(root,["adbdump","--format","json",str(file)],data=True)["info"]
            p=apk.ApkRow(info["name"],info["version"],info["arch"],file.stat().st_size,info["hashes"],"apk_v3_adb",tuple(info.get("depends",[])),tuple(info.get("provides",[])))
    else:raise ValueError("未知 APK schema")
    return {"name":p.name,"version":p.version,"arch":p.arch,"requires":list(p.depends),"provides":list(p.provides),"index_digest":p.checksum}

def signed_v3(rows,repo):
    with apk_native.workspace(repo.signing_public_keys_json) as root:
        private=root/"signing.pem"
        fd=os.open(private,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as out:out.write(_cipher().decrypt(repo.encrypted_signing_key))
        total=0;args=[]
        for row in rows:
            total+=row.artifact.size_bytes
            if total>512*1024**2 or len(args)>2048:raise ValueError("单次 APK 构建超出临时空间预算")
            file=root/(row.package_name+"-"+row.epoch_version_release+".apk")
            with file.open("xb") as dst,storage.read(row.artifact.object_key) as src:
                remaining=row.artifact.size_bytes;h=hashlib.sha256()
                while data:=src.read(min(65536,remaining+1)):
                    remaining-=len(data)
                    if remaining<0:raise ValueError("托管包对象过长")
                    h.update(data);dst.write(data)
                if remaining or h.hexdigest()!=row.artifact.expected_sha256:raise ValueError("托管包对象不完整")
            args.append(str(file))
        target=root/"out"/"packages.adb"
        apk_native.run(root,["mkndx","--hash","sha256","--sign-key",str(private),"-o",str(target),*args])
        if not target.is_file() or target.stat().st_size>16*1024**2:raise ValueError("托管索引结果无效")
        return target.read_bytes()

def build(repo):
    from . import catalog
    from ..models import Repository,PackageIndexEntry
    rows=list(HostedPackage.objects.filter(repository=repo).select_related("artifact").order_by("pk")[:20001])
    if not rows or len(rows)>20000:raise ValueError("托管 APK 数量无效")
    snapshot=[r.pk for r in rows]
    result=[]
    for key in sorted(apk.partitions(repo)):
        arch=key.split("/")[-1] if repo.apk_layout=="alpine" else key.split("/")[2] if repo.apk_layout=="openwrt_feed" else None
        group=[p for p in rows if arch is None or p.architecture in (arch,"noarch")]
        if not group:continue
        if any(r.artifact.status!="ready" for r in group):raise ValueError("仓库包未就绪")
        raw=signed_v2(group,repo) if repo.apk_schema=="v2" else signed_v3(group,repo)
        def bind(current,rel):
            if list(HostedPackage.objects.filter(repository=current).order_by("pk").values_list("pk",flat=True))!=snapshot:raise ValueError("托管集合变化，请重试")
            for p in group:
                qs=PackageIndexEntry.objects.filter(repository=current,releases=rel,package_name=p.package_name,
                    epoch_version_release=p.epoch_version_release,architecture=p.architecture,size_bytes=p.artifact.size_bytes)
                if qs.update(expected_sha256=p.artifact.expected_sha256)!=1:raise ValueError("托管 APK 身份绑定失败")
        release=catalog.insert_release(repo,key,{apk.index_names(repo)[0]:raw},before_publish=bind)
        result.append(str(release.pk))
    if not result:raise ValueError("没有适用架构的托管包")
    return {"releases":result}
