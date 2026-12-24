"""Gitea 仓库只读引用浏览：分支、提交与目录内容。

本服务只服务面板侧自研代码页，不向最终用户暴露 Gitea 原生界面。
所有读取都必须先通过调用方绑定校验，再按项目范围复核。
"""
from __future__ import annotations

import base64
import re
from collections.abc import Mapping

from ..client import GiteaClient

# Gitea 对列表接口的默认页大小是 30；egress 响应上限 1 MiB，硬性禁止放大。
DEFAULT_PAGE_SIZE = 30
MAX_PAGE_SIZE = 50
MAX_PAGE = 10_000
MAX_PATH_LENGTH = 512
INDEX_PAGE_SIZE = 300
INDEX_MAX_PAGE = 100

_COMMIT_SHA = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
# 分支/tag 名沿用 Gitea 的宽松规则，但显式拒绝能改变 URL 语义的字符。
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,254}$")


class RepositoryRefError(ValueError):
    """只读引用请求参数非法。"""


def _positive_int(value: object, field: str, *, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RepositoryRefError(f"{field} must be an integer")
    if not 1 <= value <= maximum:
        raise RepositoryRefError(f"{field} is out of range")
    return value


def page_number(value: object) -> int:
    """归一化页码，缺省为第 1 页。"""
    if value is None or value == "":
        return 1
    try:
        normalized = int(value) if not isinstance(value, bool) else 0
    except (TypeError, ValueError) as exc:
        raise RepositoryRefError("page must be an integer") from exc
    return _positive_int(normalized, "page", maximum=MAX_PAGE)


def page_size(value: object) -> int:
    """归一化页大小，缺省 30，上限 50。"""
    if value is None or value == "":
        return DEFAULT_PAGE_SIZE
    try:
        normalized = int(value) if not isinstance(value, bool) else 0
    except (TypeError, ValueError) as exc:
        raise RepositoryRefError("limit must be an integer") from exc
    return _positive_int(normalized, "limit", maximum=MAX_PAGE_SIZE)


def commit_sha(value: object) -> str:
    """校验完整 commit SHA；短 SHA 与分支名一律拒绝。"""
    text = str(value or "").strip().lower()
    if not _COMMIT_SHA.fullmatch(text):
        raise RepositoryRefError("commit must be a full commit SHA")
    return text


def ref_name(value: object, *, default: str) -> str:
    """校验分支或 tag 名；缺省回退到仓库默认分支。"""
    text = str(value or "").strip()
    if not text:
        text = str(default or "").strip()
    if not _REF.fullmatch(text) or ".." in text or text.endswith(".lock"):
        raise RepositoryRefError("ref is invalid")
    return text


def archive_path(value: object) -> str:
    """校验仓库内相对路径，拒绝绝对路径与任何 `..` 段。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > MAX_PATH_LENGTH or text.startswith("/") or "\\" in text:
        raise RepositoryRefError("path is invalid")
    parts = text.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise RepositoryRefError("path is invalid")
    return text


def _content_path(path: str) -> str:
    """把相对路径转成 Gitea contents API 的路径段。"""
    return "/".join(_quote_segment(part) for part in path.split("/")) if path else ""


def _quote_segment(segment: str) -> str:
    from urllib.parse import quote

    return quote(segment, safe="")


def _branch_name(value: object) -> str:
    name = str(value or "").strip()
    if not name or len(name) > 255:
        raise RepositoryRefError("branch name is invalid")
    return name


def _commit_entry(item: object) -> dict:
    """从 Gitea 提交对象抽出面板需要的稳定字段。"""
    if not isinstance(item, Mapping):
        raise RepositoryRefError("commit entry is invalid")
    commit = item.get("commit")
    if not isinstance(commit, Mapping):
        raise RepositoryRefError("commit detail is invalid")
    author = commit.get("author")
    if not isinstance(author, Mapping):
        author = {}
    sha = str(item.get("sha") or "").strip().lower()
    if not _COMMIT_SHA.fullmatch(sha):
        raise RepositoryRefError("commit sha is invalid")
    return {
        "sha": sha,
        "subject": str(commit.get("message") or "").split("\n", 1)[0][:1000],
        "message": str(commit.get("message") or "")[:4000],
        "author_name": str(author.get("name") or "")[:255],
        "author_email": str(author.get("email") or "")[:254],
        "committed_at": str(author.get("date") or commit.get("committer", {}).get("date") or "")[:64],
        "url": str(item.get("html_url") or "")[:500],
    }


def _tree_entry(item: object) -> dict:
    """从 Gitea contents 条目抽出树节点字段。"""
    if not isinstance(item, Mapping):
        raise RepositoryRefError("tree entry is invalid")
    kind = str(item.get("type") or "")
    if kind not in {"file", "dir", "symlink", "submodule"}:
        kind = "file"
    name = str(item.get("name") or "")
    path = str(item.get("path") or "")
    if not name or not path:
        raise RepositoryRefError("tree entry path is invalid")
    return {
        "name": name[:255],
        "path": path[:MAX_PATH_LENGTH],
        "kind": "directory" if kind == "dir" else "file",
        "size_bytes": int(item.get("size") or 0) if kind == "file" else 0,
    }


class RepositoryRefService:
    """按调用方绑定的只读仓库引用浏览。"""

    def __init__(self, *, client: GiteaClient, bindings):
        self._client = client
        self._bindings = bindings

    def branches(self, binding: Mapping[str, object], *, page: int = 1, limit: int = DEFAULT_PAGE_SIZE) -> dict:
        """列出仓库分支；返回分页结果与默认分支。"""
        organization, repository = self._coordinates(binding)
        payload = self._client.request(
            "GET",
            f"/repos/{organization}/{repository}/branches",
            params={"page": page, "limit": limit},
        )
        if not isinstance(payload, list):
            raise RepositoryRefError("branch list response is invalid")
        items = [{"name": _branch_name(item.get("name"))} for item in payload if isinstance(item, Mapping)]
        return {
            "list": items,
            "page": page,
            "limit": limit,
            "has_more": len(items) >= limit,
            "default_branch": str(binding.get("default_branch") or "main"),
        }

    def commits(
        self,
        binding: Mapping[str, object],
        *,
        ref: str,
        page: int = 1,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> dict:
        """列出指定引用上的提交历史。"""
        organization, repository = self._coordinates(binding)
        payload = self._client.request(
            "GET",
            f"/repos/{organization}/{repository}/commits",
            params={"sha": ref, "page": page, "limit": limit},
        )
        if not isinstance(payload, list):
            raise RepositoryRefError("commit list response is invalid")
        items = []
        mappings: dict[int, object] = {}
        for item in payload:
            entry = _commit_entry(item)
            # Native account association is not inferred from the commit email or raw name.
            account = item.get("author")
            if isinstance(account, Mapping):
                remote_id = account.get("id")
                login = account.get("login")
                if type(remote_id) is int and remote_id > 0 and login == entry["author_name"]:
                    if login == "sm-scm-service":
                        entry["author_kind"] = "system"
                    elif isinstance(login, str) and (match := re.fullmatch(r"sm-u-([1-9][0-9]{0,18})", login)):
                        user_id = int(match.group(1))
                        if user_id > 2**31 - 1:
                            items.append(entry)
                            continue
                        if user_id not in mappings:
                            mappings[user_id] = self._bindings.get_user_mapping(user_id)
                        mapping = mappings[user_id]
                        if (isinstance(mapping, Mapping) and mapping.get("state") == "active"
                                and mapping.get("username") == login
                                and mapping.get("user_id") == user_id
                                and mapping.get("gitea_user_id") == remote_id):
                            entry["author_user_id"] = user_id
            items.append(entry)
        return {
            "list": items,
            "page": page,
            "limit": limit,
            "has_more": len(items) >= limit,
            "ref": ref,
        }

    def tree(
        self,
        binding: Mapping[str, object],
        *,
        commit: str,
        path: str = "",
    ) -> dict:
        """列出某个提交下指定目录的内容；文件则返回空目录加自身条目。"""
        organization, repository = self._coordinates(binding)
        suffix = _content_path(path)
        endpoint = f"/repos/{organization}/{repository}/contents"
        if suffix:
            endpoint = f"{endpoint}/{suffix}"
        payload = self._client.request("GET", endpoint, params={"ref": commit})
        if isinstance(payload, Mapping):
            items = [_tree_entry(payload)]
        elif isinstance(payload, list):
            items = [_tree_entry(item) for item in payload]
        else:
            raise RepositoryRefError("tree response is invalid")
        items.sort(key=lambda item: (item["kind"] != "directory", item["name"].lower(), item["path"]))
        return {
            "commit": commit,
            "path": path,
            "entries": items,
        }

    def tree_index_page(self, binding: Mapping[str, object], *, commit: str, page: int) -> dict:
        """Return a bounded recursive Git tree page, never blob contents."""
        organization, repository = self._coordinates(binding)
        page = _positive_int(page, "page", maximum=INDEX_MAX_PAGE)
        payload = self._client.request(
            "GET", f"/repos/{organization}/{repository}/git/trees/{commit_sha(commit)}",
            params={"recursive": True, "page": page, "per_page": INDEX_PAGE_SIZE},
        )
        if not isinstance(payload, Mapping) or not isinstance(payload.get("tree"), list) or type(payload.get("truncated")) is not bool or payload.get("page") != page:
            raise RepositoryRefError("tree index response is invalid")
        rows = payload["tree"]
        if len(rows) > INDEX_PAGE_SIZE or (not rows and payload["truncated"]):
            raise RepositoryRefError("tree index page is invalid")
        entries = []
        for item in rows:
            if not isinstance(item, Mapping):
                raise RepositoryRefError("tree index entry is invalid")
            raw_path = item.get("path")
            if type(raw_path) is not str or not raw_path or archive_path(raw_path) != raw_path:
                raise RepositoryRefError("tree index path is invalid")
            name = raw_path.rsplit("/", 1)[-1]
            mode = str(item.get("mode") or "")
            if len(name) > 255 or any(ord(char) < 32 or ord(char) == 127 for char in raw_path):
                continue
            if mode not in {"040000", "40000", "100644", "100755"}:
                continue
            directory = mode in {"040000", "40000"}
            size = 0 if directory else item.get("size")
            if type(size) is not int or size < 0:
                raise RepositoryRefError("tree index size is invalid")
            entries.append({"name": name, "path": raw_path, "kind": "directory" if directory else "file", "size_bytes": size})
        return {"commit": commit, "path": "", "entries": entries, "page": page, "truncated": payload["truncated"]}

    def file(self, binding: Mapping[str, object], *, commit: str, path: str) -> dict:
        """读取单个文件的只读内容；二进制与超限内容不返回正文。"""
        if not path:
            raise RepositoryRefError("path is required")
        organization, repository = self._coordinates(binding)
        payload = self._client.request(
            "GET",
            f"/repos/{organization}/{repository}/contents/{_content_path(path)}",
            params={"ref": commit},
        )
        if not isinstance(payload, Mapping) or str(payload.get("type") or "") != "file":
            raise RepositoryRefError("file response is invalid")
        encoding = str(payload.get("encoding") or "")
        content = str(payload.get("content") or "")
        size = int(payload.get("size") or 0)
        mode = ''
        editable = False
        if encoding == 'base64' and 0 <= size <= 512 * 1024:
            try:
                raw = base64.b64decode(content.replace('\n', '').replace('\r', ''), validate=True)
                raw.decode('utf-8')
                if len(raw) == size and b'\0' not in raw and not raw.startswith(b'version https://git-lfs.github.com/spec/v1'):
                    mode = self._file_mode(organization, repository, commit, path)
                    editable = mode in {'100644', '100755'}
            except (ValueError, UnicodeError):
                pass
        return {
            "path": str(payload.get("path") or path)[:MAX_PATH_LENGTH],
            "size_bytes": size,
            "encoding": encoding,
            "content": content if encoding == "base64" else "",
            "kind": "file",
            "mode": mode,
            "editable": editable,
        }

    def _file_mode(self, organization: str, repository: str, commit: str, path: str) -> str:
        # Traverse immutable Git tree entries; contents can hide symlink/gitlink semantics.
        sha = commit
        for index, part in enumerate(path.split('/')):
            entry = None
            for page in range(1, 21):
                payload = self._client.request('GET', f'/repos/{organization}/{repository}/git/trees/{sha}',
                    params={'recursive': False, 'page': page, 'per_page': 100})
                if type(payload) is not dict or type(payload.get('tree')) is not list:
                    return ''
                entries = payload['tree']
                entry = next((item for item in entries if type(item) is dict and item.get('path') == part), None)
                if entry is not None or not payload.get('truncated') or not entries:
                    break
            if entry is None:
                return ''
            mode = str(entry.get('mode') or '')
            if index == len(path.split('/')) - 1:
                return mode
            if mode not in {'040000', '40000'}:
                return ''
            sha = commit_sha(entry.get('sha'))
        return ''

    def _coordinates(self, binding: Mapping[str, object]) -> tuple[str, str]:
        organization = str(binding.get("organization_name") or "")
        repository = str(binding.get("repository_name") or "")
        if not organization or not repository:
            raise RepositoryRefError("repository binding is incomplete")
        return organization, repository


__all__ = (
    "DEFAULT_PAGE_SIZE",
    "MAX_PAGE_SIZE",
    "RepositoryRefError",
    "RepositoryRefService",
    "archive_path",
    "commit_sha",
    "page_number",
    "page_size",
    "ref_name",
)
