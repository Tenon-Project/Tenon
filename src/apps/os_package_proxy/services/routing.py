"""仓库路径与 YUM 分区契约；变更上游前只接受仓库声明的枚举。"""
from __future__ import annotations

import re
from collections.abc import Collection
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

_SEGMENT = re.compile(r"[A-Za-z0-9_+~:@.-]{1,255}", re.ASCII)
_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_VARIABLES = ("$releasever", "$basearch")


def checked_slug(value: str) -> str:
    """仓库标识是 URL 的单一小写段。"""
    if not _SLUG.fullmatch(value):
        raise ValueError("仓库标识无效")
    return value


def components(path: str) -> tuple[str, ...]:
    """检查未转义的仓库相对路径，不做容错解码或归一化。"""
    if len(path) > 2048:
        raise ValueError("仓库路径过长")
    parts = tuple(path.split("/"))
    if not all(p not in (".", "..") and _SEGMENT.fullmatch(p) for p in parts):
        raise ValueError("仓库路径无效")
    return parts


@dataclass(frozen=True)
class RepoPath:
    """隔离的仓库分区与未解析的包/元数据相对路径。"""

    partition: str
    relative_path: str
    releasever: str = ""
    basearch: str = ""


def yum_path(path: str, *, variable: bool, releasevers: Collection[str],
             basearches: Collection[str]) -> RepoPath:
    """分离来自客户端的路径与受控替换变量；不接受通配授权。"""
    parts = components(path)
    if not variable:
        return RepoPath("", path)
    if len(parts) < 3 or parts[0] not in releasevers or parts[1] not in basearches:
        raise ValueError("未登记的发行版本或架构")
    return RepoPath("/".join(parts[:2]), "/".join(parts[2:]), parts[0], parts[1])


def upstream_path(base: str, route: RepoPath) -> str:
    """只在根路径的完整段替换变量；保留原始 HTTPS origin。"""
    url = urlsplit(base)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.password is not None or url.query or url.fragment or "$" in url.netloc
            or not base.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in base)):
        raise ValueError("上游镜像根地址无效")
    mapping = dict(zip(_VARIABLES, (route.releasever, route.basearch)))
    parts = url.path.strip("/").split("/") if url.path.strip("/") else []
    for index, value in enumerate(parts):
        if value in mapping:
            if not mapping[value]:
                raise ValueError("缺少仓库分区变量")
            parts[index] = mapping[value]
    parts.extend(components(route.relative_path))
    path = "/".join(parts)
    components(path)
    return urlunsplit((url.scheme, url.netloc, "/" + path, "", ""))
