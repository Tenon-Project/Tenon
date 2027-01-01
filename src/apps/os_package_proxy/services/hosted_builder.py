"""托管软件包只解析包头，不解包 payload、不执行安装脚本。"""
from __future__ import annotations

import gzip
import hashlib
import io
import lzma
import struct
import tarfile
from collections.abc import Sequence
from datetime import datetime,timezone,timedelta
from email.utils import format_datetime
from typing import BinaryIO
from xml.etree.ElementTree import Element,SubElement,tostring
from . import metadata
from .metadata import Package

MAX_CONTROL=8*1024**2
MAX_HEADER=12*1024**2
MAX_PACKAGES=20000


def _exact(src: BinaryIO,n: int) -> bytes:
    value=src.read(n)
    if len(value)!=n:raise ValueError("包头不完整")
    return value


def deb_header(src: BinaryIO) -> dict[str,str]:
    """读 Debian ar/control.tar 的普通 control 文件；数据归档从不解压。"""
    if _exact(src,8)!=b"!<arch>\n":raise ValueError("不是 Debian 归档")
    version=False
    for _ in range(32):
        hdr=_exact(src,60)
        if hdr[58:]!=b"`\n":raise ValueError("ar 头无效")
        name=hdr[:16].decode("ascii").strip().rstrip("/")
        n=metadata.length(hdr[48:58].decode("ascii").strip())
        if name=="debian-binary":
            if version or n!=4 or _exact(src,n)!=b"2.0\n":raise ValueError("未知 Debian 格式")
            version=True
        elif name in ("control.tar","control.tar.gz","control.tar.xz","control.tar.zst","control.tar.bz2"):
            if not version or n>MAX_CONTROL:raise ValueError("Debian 控制归档无效")
            blob=io.BytesIO(_exact(src,n))
            with metadata.open_index(blob,name,limit=MAX_CONTROL) as bounded, tarfile.open(fileobj=bounded,mode="r|") as archive:
                control=None
                for i,entry in enumerate(archive):
                    if i>=128:raise ValueError("控制归档文件过多")
                    if entry.name.removeprefix("./")!="control":continue
                    if control is not None or not entry.isreg() or not 0<entry.size<256*1024:raise ValueError("控制文件无效")
                    stream=archive.extractfile(entry)
                    if stream is None:raise ValueError("控制文件不可读")
                    with stream: blocks=list(metadata.records(stream))
                    if len(blocks)!=1:raise ValueError("控制文件不是单个记录")
                    control=blocks[0]
            if not control or not all(control.get(k) for k in ("package","version","architecture")):
                raise ValueError("控制记录无效")
            return control
        else:
            if name.startswith("data.tar") or n>MAX_CONTROL:raise ValueError("未找到控制归档")
            _exact(src,n)
        if n%2:_exact(src,1)
    raise ValueError("未找到 Debian 控制归档")


def _rpm_table(src: BinaryIO) -> tuple[bytes,dict[int,tuple[int,int,int]],int]:
    header=_exact(src,16)
    if header[:4]!=bytes.fromhex("8eade801"):raise ValueError("RPM Header Magic 无效")
    indexes,size=struct.unpack(">II",header[8:])
    if indexes>8192 or size>MAX_HEADER:raise ValueError("RPM 包头超出上限")
    fields={}
    for tag,typ,off,count in struct.iter_unpack(">IIII",_exact(src,indexes*16)):
        if off>size or count>65536 or tag in fields:raise ValueError("RPM 字段偏移或数量无效")
        fields[tag]=typ,off,count
    return _exact(src,size),fields,16+indexes*16+size


def rpm_header(src: BinaryIO) -> dict[str,str]:
    """按 RPM lead、对齐后的签名头与实际 header 读取结构化字段。"""
    lead=_exact(src,96)
    if lead[:4]!=bytes.fromhex("edabeedb") or lead[4] not in (3,4):raise ValueError("不支持的 RPM 格式")
    _,_,n=_rpm_table(src)
    _exact(src,(-n)%8)
    store,tags,_=_rpm_table(src)
    def values(tag: int) -> list[str]:
        if tag not in tags:return []
        typ,off,count=tags[tag]
        if typ in (3,4,5):
            n,shape={3:(2,">H"),4:(4,">I"),5:(8,">Q")}[typ]
            end=off+n*count
            if end>len(store):raise ValueError("RPM 整数字段截断")
            return [str(v[0]) for v in struct.iter_unpack(shape,store[off:end])]
        if typ not in (6,8,9) or typ==6 and count!=1:raise ValueError("RPM 字段类型无效")
        result=[]
        for _ in range(count):
            end=store.find(b"\0",off,min(len(store),off+4097))
            if end<off:raise ValueError("RPM 字符串字段无效")
            result.append(store[off:end].decode("utf-8"))
            off=end+1
        return result
    def one(tag: int) -> str:
        result=values(tag)
        if len(result)!=1 or not result[0]:raise ValueError("RPM 缺少标识字段")
        return result[0]
    def relations(names: int,vers: int,flags: int) -> str:
        out=[];nn,vv,ff=values(names),values(vers),values(flags)
        if len(nn)!=len(vv) or len(nn)!=len(ff):raise ValueError("RPM 依赖字段不完整")
        for name,ver,flag in zip(nn,vv,ff):
            op={2:"<",4:">",8:"=",10:"<=",12:">="}.get(int(flag)&14,"")
            out.append(f"{name} {op} {ver}" if op and ver else name)
        return ", ".join(out)
    epoch=(values(1003) or ["0"])[0]
    evr=(epoch+":" if epoch!="0" else "")+one(1001)+"-"+one(1002)
    dirs,bases,indices,modes=values(1118),values(1117),values(1116),values(1030)
    if not len(indices)==len(bases)==len(modes):raise ValueError("RPM 文件清单不完整")
    files=[]
    for directory,base,mode in zip(indices,bases,modes):
        i=int(directory)
        if i>=len(dirs) or not dirs[i].startswith("/") or not dirs[i].endswith("/") or "/" in base or base in (".",".."):raise ValueError("RPM 文件目录无效")
        path=dirs[i]+base
        if len(path)>2048 or any(ord(c)<32 for c in path):raise ValueError("RPM 文件元数据无效")
        files.append((path,"dir" if int(mode)&0o170000==0o040000 else "file"))
    details={"installed":int((values(5009) or values(1009) or ["0"])[0]),"build":int((values(1006) or ["0"])[0]),
             "summary":(values(1004) or [""])[0],"files":files}
    return {"package":one(1000),"version":evr,"architecture":one(1022),"rpm_details":details,
            "depends":relations(1049,1050,1048),"provides":relations(1047,1113,1112)}


def apt_objects(suite: str, component: str, archs: Sequence[str], packages: Sequence[Package]) -> tuple[dict[str,bytes],bytes]:
    """按架构构建标准 Packages 索引和带 SHA256 的 Release。"""
    if len(packages)>MAX_PACKAGES:raise ValueError("托管包目录超出单代构建预算")
    from .routing import components
    components(suite);components(component)
    files={}
    for arch in archs:
        components(arch)
        text=[]
        for p in sorted((p for p in packages if p.arch in (arch,"all")),key=lambda p:(p.name,p.version,p.path)):
            fields={"Package":p.name,"Version":p.version,"Architecture":p.arch,"Filename":p.path,"Size":str(p.size),
                    "SHA256":p.sha256,"Description":p.name,"Maintainer":"Tenon <packages@localhost>"}
            if p.requires:fields["Depends"]=", ".join(p.requires)
            if p.provides:fields["Provides"]=", ".join(p.provides)
            if any("\n" in v or "\r" in v for v in fields.values()):raise ValueError("包字段包含非法换行")
            text.append("".join(f"{k}: {v}\n" for k,v in fields.items())+"\n")
        data="".join(text).encode();base=f"{component}/binary-{arch}/Packages"
        files.update({base:data,base+".gz":gzip.compress(data,mtime=0),base+".xz":lzma.compress(data)})
    now=datetime.now(timezone.utc)
    release=(f"Origin: Tenon\nLabel: Tenon\nSuite: {suite}\nCodename: {suite}\nDate: {format_datetime(now)}\n"
             f"Valid-Until: {format_datetime(now+timedelta(days=7))}\nArchitectures: {' '.join(archs)}\n"
             f"Components: {component}\nAcquire-By-Hash: yes\nSHA256:\n")
    release+="".join(f" {hashlib.sha256(d).hexdigest()} {len(d)} {p}\n" for p,d in sorted(files.items()))
    return files,release.encode()


def yum_objects(packages: Sequence[Package]) -> tuple[dict[str,bytes],bytes]:
    """构建标准压缩 primary/filelists/other 和内容寻址的 repomd。"""
    if len(packages)>MAX_PACKAGES:raise ValueError("托管包目录超出单代构建预算")
    from .preheat_resolver import parse_need
    common="http://linux.duke.edu/metadata/"
    primary=Element("metadata",{"xmlns":common+"common","xmlns:rpm":common+"rpm","packages":str(len(packages))})
    extras={k:Element(k if k=="filelists" else "otherdata",{"xmlns":common+k,"packages":str(len(packages))}) for k in ("filelists","other")}
    for pkg in sorted(packages,key=lambda p:(p.name,p.version,p.arch)):
        epoch,sep,body=pkg.version.partition(":")
        if not sep:epoch,body="0",pkg.version
        ver,_,release=body.rpartition("-")
        version={"epoch":epoch,"ver":ver or body,"rel":release if ver else ""}
        p=SubElement(primary,"package",{"type":"rpm"})
        SubElement(p,"name").text=pkg.name;SubElement(p,"arch").text=pkg.arch;SubElement(p,"version",version)
        SubElement(p,"checksum",{"type":"sha256","pkgid":"YES"}).text=pkg.sha256
        details=pkg.rpm_details or {}
        for key in ("summary","description","packager","url"):SubElement(p,key).text=(details.get("summary") or pkg.name) if key=="summary" else ""
        SubElement(p,"time",{"file":"0","build":str(details.get("build",0))})
        SubElement(p,"size",{"package":str(pkg.size),"installed":str(details.get("installed",0)),"archive":"0"})
        SubElement(p,"location",{"href":pkg.path})
        fmt=SubElement(p,"format")
        for name,items in (("requires",pkg.requires),("provides",pkg.provides)):
            group=SubElement(fmt,"rpm:"+name)
            for requirement in items:
                n=parse_need(requirement)
                attrs={"name":n.name}
                if n.op:
                    e,s,v=n.version.partition(":")
                    if not s:e,v="0",n.version
                    v,h,r=v.rpartition("-")
                    attrs.update(flags={"<":"LT","<=":"LE","=":"EQ",">=":"GE",">":"GT"}[n.op],
                                 epoch=e,ver=v if h else r,rel=r if h else "")
                SubElement(group,"rpm:entry",attrs)
        for kind,root in extras.items():
            item=SubElement(root,"package",{"pkgid":pkg.sha256,"name":pkg.name,"arch":pkg.arch})
            SubElement(item,"version",version)
            if kind=="filelists":
                for path,typ in details.get("files",()):
                    attrs={"type":"dir"} if typ=="dir" else {}
                    SubElement(item,"file",attrs).text=path
                    if path.startswith(("/usr/bin/","/usr/sbin/","/bin/","/sbin/","/etc/")):SubElement(fmt,"file",attrs).text=path
    repomd=Element("repomd",{"xmlns":common+"repo"})
    stamp=str(int(datetime.now(timezone.utc).timestamp()));SubElement(repomd,"revision").text=stamp
    files={}
    for kind,root in {"primary":primary,**extras}.items():
        raw=tostring(root,encoding="utf-8",xml_declaration=True);z=gzip.compress(raw,mtime=0)
        sha=hashlib.sha256(z).hexdigest();path=f"repodata/{sha}-{kind}.xml.gz";files[path]=z
        row=SubElement(repomd,"data",{"type":kind})
        SubElement(row,"checksum",{"type":"sha256"}).text=sha;SubElement(row,"open-checksum",{"type":"sha256"}).text=hashlib.sha256(raw).hexdigest()
        SubElement(row,"location",{"href":path});SubElement(row,"timestamp").text=stamp
        SubElement(row,"size").text=str(len(z));SubElement(row,"open-size").text=str(len(raw))
    return files,tostring(repomd,encoding="utf-8",xml_declaration=True)
