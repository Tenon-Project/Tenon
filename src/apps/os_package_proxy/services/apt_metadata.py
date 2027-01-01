"""APT 已验签 Release / Packages 的精确路径解析。"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from collections.abc import Iterator
from typing import BinaryIO
from .metadata import IndexFile, InvalidMetadata, Package, digest, length, records
from .routing import components


def release_entries(verified_release: bytes, root: str) -> Iterator[IndexFile]:
    """从已验签 Release 的 SHA256 段提取明细，不能用未验证响应调用。"""
    if len(verified_release)>2*1024**2:
        raise InvalidMetadata("Release 过大")
    blocks = iter(records(io.BytesIO(verified_release)))
    data = next(blocks,{})
    if next(blocks,None) is not None or not data.get("sha256"):
        raise InvalidMetadata("Release 缺少 SHA256 清单")
    if "valid-until" in data:
        try:
            expires = parsedate_to_datetime(data["valid-until"])
            if not expires.tzinfo or expires <= datetime.now(timezone.utc):
                raise InvalidMetadata("签名 Release 已过期")
        except (TypeError, OverflowError) as exc:
            raise InvalidMetadata("Release 有效期无效") from exc
    seen:set[str]=set()
    for line in data["sha256"].splitlines():
        if not line.strip():
            continue
        fields=line.split()
        if len(fields)!=3:
            raise InvalidMetadata("Release 哈希表格式无效")
        sha,n,path=fields
        parts=components(path)
        path=f"{root}/{path}" if root else path
        if path in seen:
            raise InvalidMetadata("Release 含重复条目")
        seen.add(path)
        kind="packages" if parts[-1].split(".")[0]=="Packages" else "auxiliary"
        yield IndexFile(path,digest(sha),length(n),kind)
        if data.get("acquire-by-hash","").lower()=="yes":
            prefix=path.rpartition("/")[0]
            alias=(prefix+"/" if prefix else "")+"by-hash/SHA256/"+digest(sha)
            yield IndexFile(alias,digest(sha),length(n),kind)


def packages(raw: BinaryIO, *, security: bool=False) -> Iterator[Package]:
    """逐段解析，依赖保持分组和 OR 选择关系。"""
    for row in records(raw):
        try:
            path=row["filename"].removeprefix("./")
            if not path.endswith((".deb",".udeb")):
                raise InvalidMetadata("非法 Debian 包路径")
            dependencies=",".join(filter(None,(row.get("pre-depends",""),row.get("depends",""))))
            yield Package(row["package"],row["version"],row["architecture"],path,digest(row["sha256"]),
                          length(row["size"]),tuple(x.strip() for x in dependencies.split(",") if x.strip()),
                          tuple(x.strip() for x in row.get("provides","").split(",") if x.strip()),security)
        except KeyError as exc:
            raise InvalidMetadata("Packages 缺少必要字段") from exc
