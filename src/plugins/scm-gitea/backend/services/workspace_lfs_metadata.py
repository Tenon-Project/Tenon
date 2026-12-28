"""受限 LFS 元数据访问；响应中永不返回原生链接或凭据。"""

from __future__ import annotations

import json
import re

from ..client import DEFAULT_API_BASE_URL, GITEA_EGRESS, _validate_base_url
from ..serializers import stable_project_organization, repository_slug

_OID = re.compile(r"[0-9a-f]{64}\Z")
_MEDIA = "application/vnd.git-lfs+json"


def _valid_pointer(pointer):
    """校验单个 LFS 指针结构是否合法。

    Args:
        pointer: 待校验的 LFS 指针对象。

    Returns:
        指针合法返回 True，否则返回 False。
    """
    return (type(pointer) is dict and set(pointer) == {"oid", "size"} and type(pointer["oid"]) is str
            and bool(_OID.fullmatch(pointer["oid"])) and type(pointer["size"]) is int and 0 <= pointer["size"] < 2**63)


def workspace_lfs_metadata(*, request, base_url, repository, project_id, username, operation, metadata):
    """仅向 Gitea 已授权仓库的两个小型 POST API 发起实际用户请求。

    支持 verify、download、upload 三种 LFS 操作，校验元数据结构后
    以受限用户身份请求 Gitea 的 LFS 端点，且永不返回原生链接或凭据。

    Args:
        request: 底层 HTTP 请求函数，接收方法、URL 与选项。
        base_url: Gitea API 基址，缺省时使用默认值。
        repository: 仓库信息字典，需含 organization_name 与 repository_name。
        project_id: 项目标识，用于推导稳定的组织名。
        username: 已授权的原生 Gitea 用户名，作为 X-WEBAUTH-USER 传递。
        operation: LFS 操作类型，取值 verify、download 或 upload。
        metadata: LFS 元数据，verify 为指针，其余为批量对象请求。

    Returns:
        verify 返回 {"verified": True}；其余返回 {"objects": [...]} 对象列表。

    Raises:
        ValueError: 元数据、指针、批量请求或 Gitea 响应不合法时抛出。
        PermissionError: 仓库组织不一致或 Gitea LFS 元数据不可用时抛出。
    """
    if type(metadata) is not dict or len(json.dumps(metadata).encode("utf-8")) > 128 * 1024:
        raise ValueError("invalid LFS metadata")
    if operation == "verify":
        if not _valid_pointer(metadata):
            raise ValueError("invalid LFS pointer")
        suffix = "verify"
    elif operation in {"download", "upload"}:
        if (set(metadata) != {"operation", "objects", "transfers"} or metadata["operation"] != operation
                or metadata["transfers"] != ["basic"] or type(metadata["objects"]) is not list
                or not 1 <= len(metadata["objects"]) <= 256 or not all(_valid_pointer(x) for x in metadata["objects"])
                or len({x["oid"] for x in metadata["objects"]}) != len(metadata["objects"])):
            raise ValueError("invalid LFS batch")
        suffix = "objects/batch"
    else:
        raise ValueError("invalid LFS operation")
    organization = stable_project_organization(project_id)
    if repository.get("organization_name") != organization:
        raise PermissionError("LFS repository organization differs")
    name = repository_slug(repository.get("repository_name"))
    host = _validate_base_url(base_url or DEFAULT_API_BASE_URL).removesuffix("/api/v1")
    response = request("POST", f"{host}/{organization}/{name}.git/info/lfs/{suffix}",
                       egress=GITEA_EGRESS, json=metadata, headers={"X-WEBAUTH-USER": username,
                           "Content-Type": _MEDIA, "Accept": _MEDIA}, timeout=15, reject_redirects=True)
    if response.status_code != 200:
        raise PermissionError("Gitea LFS metadata is unavailable")
    if operation == "verify":
        return {"verified": True}
    value = response.json()
    if type(value) is not dict or type(value.get("objects")) is not list or len(value["objects"]) != len(metadata["objects"]):
        raise ValueError("invalid Gitea LFS response")
    rows = []
    expected = {x["oid"]: x["size"] for x in metadata["objects"]}
    for item in value["objects"]:
        if (type(item) is not dict or type(item.get("oid")) is not str or item["oid"] not in expected
                or type(item.get("size")) is not int or item["size"] != expected.pop(item["oid"])):
            raise ValueError("Gitea LFS pointer differs")
        row = {"oid": item["oid"], "size": item["size"]}
        if item.get("error") is not None:
            if type(item["error"]) is not dict or type(item["error"].get("code")) is not int:
                raise ValueError("invalid Gitea LFS error")
            row["error"] = {"code": item["error"]["code"]}
        else:
            actions = item.get("actions") or {}
            allowed = {"download"} if operation == "download" else {"upload", "verify"}
            if type(actions) is not dict or any(action not in allowed for action in actions):
                raise ValueError("invalid Gitea LFS action")
            # 绝不转发或抓取任何上游 href、请求头、令牌或过期时间。
            row["actions"] = list(actions)
        rows.append(row)
    if expected:
        raise ValueError("incomplete Gitea LFS response")
    return {"objects": rows}
