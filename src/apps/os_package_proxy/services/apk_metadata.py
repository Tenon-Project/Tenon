"""Alpine/OpenWrt repository layouts and authenticated apk v2 indexes.

Archive input is never extracted to a filesystem and native package scripts are
never executed.  A signature's key ID is a display/lookup name, not a trust anchor.
"""
from __future__ import annotations
import base64
import hashlib
import io
import re
import tarfile
import zlib
from dataclasses import dataclass
from typing import BinaryIO, Iterator
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from .routing import components

MAX_INDEX=48*1024**2
MAX_KEYS=8
MAX_ROWS=100000
MAX_COMPRESSED=512*1024**2
_NAMES=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9+._~-]{0,254}\Z",re.ASCII)
_ARCH=re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}\Z",re.ASCII)


def named_keys(values):
    if not isinstance(values,list) or not 1<=len(values)<=MAX_KEYS:
        raise ValueError("APK 需要 1 至 8 把仓库公钥")
    out={}
    for item in values:
        if not isinstance(item,dict) or set(item)!={"name","pem"}:
            raise ValueError("APK 公钥须携带上游文件名与公开 PEM")
        name,pem=item["name"],item["pem"]
        if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9@._+-]{0,125}\.(?:pub|pem)",name) or name in out:
            raise ValueError("APK 公钥文件名无效")
        if not isinstance(pem,str) or len(pem)>16384 or not pem.startswith("-----BEGIN PUBLIC KEY-----"):
            raise ValueError("APK 公钥 PEM 无效")
        k=serialization.load_pem_public_key(pem.encode("ascii"))
        if not (isinstance(k,rsa.RSAPublicKey) and 2048<=k.key_size<=8192 or isinstance(k,ec.EllipticCurvePublicKey) and isinstance(k.curve,ec.SECP256R1)):
            raise ValueError("不支持的 APK 公钥")
        out[name]=k
    return out


def partitions(repo):
    def tokens(items,depth):
        if not isinstance(items,list) or len(items)>64 or any(len(components(s))!=depth for s in items):
            raise ValueError("APK 分区声明无效")
        return items
    branches=tokens(repo.allowed_branches,1)
    arches=tokens(repo.allowed_arches,1)
    feeds=tokens(repo.allowed_feeds,1)
    targets=tokens(repo.allowed_targets,2)
    kernels=tokens(repo.allowed_kernels,1)
    if repo.apk_layout=="alpine":
        it=(f"{br}/{feed}/{a}" for br in branches for feed in feeds for a in arches)
    elif repo.apk_layout=="openwrt_feed":
        it=(f"{br}/packages/{a}/{feed}" for br in branches for a in arches for feed in feeds)
    elif repo.apk_layout=="openwrt_target":
        suffixes=["packages",*("kmods/"+k for k in kernels)]
        it=(f"{br}/targets/{t}/{s}" for br in branches for t in targets for s in suffixes)
    else: raise ValueError("不支持的 APK 布局")
    out=set()
    for value in it:
        out.add(value)
        if len(out)>1024:raise ValueError("APK 分区数超出上限")
    return out


def index_names(repo):
    if repo.apk_schema not in ("auto","v2","v3"):raise ValueError("APK schema 无效")
    v3="Packages.adb" if repo.apk_layout=="alpine" else "packages.adb"
    if repo.apk_schema=="v2":return ("APKINDEX.tar.gz",)
    if repo.apk_schema=="v3":return (v3,)
    return (v3,"APKINDEX.tar.gz") if repo.apk_layout!="alpine" else ("APKINDEX.tar.gz",v3)


@dataclass(frozen=True)
class ApkRow:
    name:str
    version:str
    arch:str
    size:int
    checksum:str
    kind:str
    depends:tuple[str,...]
    provides:tuple[str,...]
    origin:str=""
    def __post_init__(self):
        if not _NAMES.fullmatch(self.name) or not _NAMES.fullmatch(self.version) or not _ARCH.fullmatch(self.arch) or type(self.size) is not int or not 0<self.size<=MAX_COMPRESSED:
            raise ValueError("APK 包字段无效")
        if self.origin and not _NAMES.fullmatch(self.origin):raise ValueError("APK 源包名无效")
        if any(not s or len(s)>512 or any(ord(c)<32 for c in s) for s in (*self.depends,*self.provides)):
            raise ValueError("APK 依赖无效")
    @property
    def filename(self):return self.name+"-"+self.version+".apk"


class Members:
    """Incremental gzip boundaries; never let a compressed input chunk allocate unbounded output."""
    def __init__(self,src:BinaryIO):
        self.src=src;self.tail=b"";self.total=0
    def take(self,limit,*,keep=False):
        z=zlib.decompressobj(31); data=bytearray()
        digests={a:hashlib.new(a) for a in ("sha1","sha256","sha512")}
        size=0
        while not z.eof:
            if not self.tail:
                self.tail=self.src.read(65536)
                self.total+=len(self.tail)
                if self.total>MAX_COMPRESSED or not self.tail:raise ValueError("APK gzip 成员缺失或超过上限")
            inp=self.tail
            try: block=z.decompress(inp,min(65536,limit-size+1))
            except zlib.error as e: raise ValueError("APK gzip 结构错误") from e
            size+=len(block)
            if size>limit:raise ValueError("APK 解压超出上限")
            self.tail=z.unused_data if z.eof else z.unconsumed_tail
            used=len(inp)-len(self.tail)
            for d in digests.values():d.update(memoryview(inp)[:used])
            if keep:data.extend(block)
        return bytes(data),{k:v.digest() for k,v in digests.items()}
    def end(self):
        if self.tail or self.src.read(1):raise ValueError("APK 存在未覆盖的额外内容")


def _files(data:bytes, *, limit:int, count:int):
    try:
        with tarfile.open(fileobj=io.BytesIO(data),mode="r:") as tar:
            names=set()
            for i,e in enumerate(tar):
                if i>=count or not e.isreg() or e.name in names or "/" in e.name or not 0<e.size<=limit:
                    raise ValueError("APK 元数据归档异常")
                names.add(e.name)
                f=tar.extractfile(e)
                if f is None:raise ValueError("APK 条目不可读")
                yield e.name,f.read(e.size)
    except (OSError,tarfile.TarError) as e:raise ValueError("APK tar 结构错误") from e


def _verify(sig:bytes, trusted, values):
    keys=named_keys(trusted)
    schemes={"RSA":("sha1",hashes.SHA1()),"RSA256":("sha256",hashes.SHA256()),"RSA512":("sha512",hashes.SHA512())}
    valid=False
    for name,raw in _files(sig,limit=16384,count=16):
        parts=name.split(".",3)
        if len(parts)!=4 or parts[:2]!=["","SIGN"]:raise ValueError("无法识别的 APK 签名结构")
        key=keys.get(parts[3]); alg=schemes.get(parts[2])
        if alg and isinstance(key,rsa.RSAPublicKey):
            try:key.verify(raw,values[alg[0]],padding.PKCS1v15(),utils.Prehashed(alg[1]))
            except InvalidSignature:continue
            valid=True
    if not valid:raise ValueError("APK 签名不受信任")


def v2_index(src: BinaryIO, trusted) -> Iterator[ApkRow]:
    m=Members(src); sig,_=m.take(256*1024,keep=True); body,d=m.take(MAX_INDEX,keep=True);m.end()
    _verify(sig,trusted,d)
    seen=False
    for name,content in _files(body,limit=MAX_INDEX,count=4):
        if name=="DESCRIPTION":continue
        if name!="APKINDEX" or seen:raise ValueError("缺少唯一的 APKINDEX")
        seen=True;fields={};records=0
        for rawline in io.BytesIO(content+b"\n\n"):
            line=rawline.rstrip(b"\r\n")
            if len(line)>65536:raise ValueError("APK 索引字段超限")
            if line:
                if len(line)<2 or line[1]!=58 or line[:1] in fields:raise ValueError("APK 索引字段冲突")
                fields[line[:1]]=line[2:].decode("utf-8");continue
            if not fields:continue
            records+=1
            if records>MAX_ROWS:raise ValueError("APK 索引条目过多")
            try:
                c=fields[b"C"];alg={"Q1":("apk_v2_q1_sha1",20),"Q2":("apk_v2_q2_sha256",32)}[c[:2]]
                if len(base64.b64decode(c[2:],validate=True))!=alg[1]:raise ValueError("APK 索引摘要长度错误")
                yield ApkRow(fields[b"P"],fields[b"V"],fields[b"A"],int(fields[b"S"]),c,alg[0],
                             tuple(fields.get(b"D","").split()),tuple(fields.get(b"p","").split()),fields.get(b"o",fields[b"P"]))
            except (KeyError,UnicodeError) as e:raise ValueError("APK 索引记录不完整") from e
            fields={}
    if not seen:raise ValueError("缺少 APKINDEX")


def v2_package(src, trusted, expected:ApkRow|None=None):
    """A separate signed datahash is mandatory; a matching control Q1 is not sufficient."""
    m=Members(src);sig,_=m.take(256*1024,keep=True);ctrl,d=m.take(4*1024**2,keep=True)
    _verify(sig,trusted,d)
    values={};deps=[];provides=[]
    for name,body in _files(ctrl,limit=2*1024**2,count=64):
        if name!=".PKGINFO":continue
        for line in body.decode("utf-8").splitlines():
            if not line or line.startswith("#"):continue
            k,sep,v=line.partition(" = ")
            if not sep:raise ValueError("APK 控制字段无效")
            if k in ("pkgname","pkgver","arch","datahash"):
                if k in values:raise ValueError("重复的 APK 标识")
                values[k]=v
            elif k=="depend":deps.append(v)
            elif k=="provides":provides.append(v)
    if not re.fullmatch(r"[0-9a-f]{64}",values.get("datahash","")):raise ValueError("APK 缺少已签名的载荷 SHA-256")
    _,data=m.take(2*1024**3);m.end()
    if data["sha256"].hex()!=values["datahash"]:raise ValueError("APK 载荷摘要错误")
    tag="Q2" if expected and expected.kind=="apk_v2_q2_sha256" else "Q1"
    index_hash=tag+base64.b64encode(d["sha256" if tag=="Q2" else "sha1"]).decode()
    try: row=ApkRow(values["pkgname"],values["pkgver"],values["arch"],m.total,index_hash,
                   "apk_v2_q2_sha256" if tag=="Q2" else "apk_v2_q1_sha1",tuple(deps),tuple(provides))
    except KeyError as e:raise ValueError("APK 缺少包标识") from e
    if expected and ((row.name,row.version,row.size,row.checksum)!=(expected.name,expected.version,expected.size,expected.checksum) or row.arch not in (expected.arch,"noarch")):
        raise ValueError("APK 与可信索引不符")
    return row
