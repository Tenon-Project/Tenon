"""不解析 DTD/外部实体的 RPM-MD 清单和包索引读取器。"""
from __future__ import annotations

from collections.abc import Iterator
from typing import BinaryIO
from xml.etree.ElementTree import Element
from defusedxml import ElementTree as SafeXML
from .metadata import IndexFile, InvalidMetadata, Package, digest, length
from .routing import components

_REPO="{http://linux.duke.edu/metadata/repo}"
_COMMON="{http://linux.duke.edu/metadata/common}"
_RPM="{http://linux.duke.edu/metadata/rpm}"


def _items(raw: BinaryIO, root_tag: str, item_tag: str) -> Iterator[Element]:
    """每次释放整个顶层子元素，不让 ElementTree 在根节点保留空占位。"""
    depth=0
    root=None
    for event,elem in SafeXML.iterparse(raw,events=("start","end"),forbid_dtd=True,forbid_entities=True,forbid_external=True):
        if event=="start":
            depth+=1
            if depth>32:
                raise InvalidMetadata("元数据嵌套过深")
            if depth==1:
                root=elem
                if elem.tag!=root_tag:
                    raise InvalidMetadata("无效的 XML 根元素")
        else:
            if depth==2 and root is not None:
                if elem.tag==item_tag:
                    yield elem
                root.remove(elem)
                elem.clear()
            depth-=1


def release_entries(raw: BinaryIO) -> Iterator[IndexFile]:
    """从已验签 repomd.xml 读取 SHA256、长度和 href。"""
    for data in _items(raw,_REPO+"repomd",_REPO+"data"):
        loc,checksum = data.find(_REPO+"location"), data.find(_REPO+"checksum")
        if loc is None or checksum is None or checksum.get("type")!="sha256":
            raise InvalidMetadata("RPM-MD 清单必须具备路径与 SHA256")
        path=loc.get("href","")
        components(path)
        kind={"primary":"primary_xml","updateinfo":"updateinfo_xml"}.get(data.get("type"),"auxiliary")
        yield IndexFile(path,digest(checksum.text or ""),length(data.findtext(_REPO+"size","")),kind)


def _relations(container: Element | None) -> tuple[str,...]:
    if container is None:
        return ()
    flags={"GT":">","GE":">=","EQ":"=","LT":"<","LE":"<="}
    result=[]
    for entry in container.findall(_RPM+"entry"):
        name=entry.get("name","")
        if not name or len(name)>512:
            raise InvalidMetadata("RPM 依赖名称无效")
        if flag:=entry.get("flags"):
            if flag not in flags or not entry.get("ver"):
                raise InvalidMetadata("RPM 版本约束无效")
            version=entry.get("ver","")
            if entry.get("epoch","0")!="0":
                version=entry.get("epoch","")+":"+version
            if entry.get("rel"):
                version+="-"+entry.get("rel","")
            name=f"{name} {flags[flag]} {version}"
        result.append(name)
    return tuple(result)


def packages(raw: BinaryIO) -> Iterator[Package]:
    """读取 primary.xml 的压缩包大小、EVR、依赖和能力。"""
    for row in _items(raw,_COMMON+"metadata",_COMMON+"package"):
        ver,loc,sha,sz=(row.find(_COMMON+x) for x in ("version","location","checksum","size"))
        if ver is None or loc is None or sha is None or sz is None or sha.get("type")!="sha256":
            raise InvalidMetadata("primary.xml 缺少必要字段")
        evr=ver.get("ver","")
        if ver.get("epoch","0")!="0":
            evr=ver.get("epoch","")+":"+evr
        if rel:=ver.get("rel"):
            evr+="-"+rel
        fmt=row.find(_COMMON+"format")
        path=loc.get("href","")
        if not path.endswith(".rpm"):
            raise InvalidMetadata("非法 RPM 包路径")
        yield Package(row.findtext(_COMMON+"name",""),evr,row.findtext(_COMMON+"arch",""),path,
                      digest(sha.text or ""),length(sz.get("package","")),
                      _relations(fmt.find(_RPM+"requires") if fmt is not None else None),
                      _relations(fmt.find(_RPM+"provides") if fmt is not None else None))


def advisories(raw: BinaryIO) -> Iterator[tuple[str,str,list[str],list[dict[str,str]]]]:
    """逐公告提取 CVE 与修复包 EVR，只保留结构化字段。"""
    for item in _items(raw,"updates","update"):
        fixed=[]
        for pkg in item.findall("./pkglist/collection/package"):
            version=pkg.get("version","")
            if pkg.get("epoch","0")!="0":
                version=pkg.get("epoch","")+":"+version
            if pkg.get("release"):
                version+="-"+pkg.get("release","")
            fixed.append({"name":pkg.get("name",""),"arch":pkg.get("arch",""),"version":version})
        refs=[r.get("id","") for r in item.findall("./references/reference") if r.get("type")=="cve"]
        yield item.findtext("id",""),item.findtext("severity",""),refs,fixed
