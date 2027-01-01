"""Gitea 仓库只读引用浏览：分支、提交与目录内容。

本服务只服务面板侧自研代码页，不向最终用户暴露 Gitea 原生界面。
所有读取都必须先通过调用方绑定校验，再按项目范围复核。
"""
from __future__ import annotations

import base64
import re
from collections.abc import Mapping
from functools import lru_cache
from time import monotonic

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
    """校验整数在 1~maximum 范围内。

    Args:
        value: 待校验的原始值。
        field: 用于错误提示的字段名。
        maximum: 允许的最大值。

    Returns:
        合法的整数。

    Raises:
        RepositoryRefError: 值不是整数或超出范围。
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise RepositoryRefError(f"{field} must be an integer")
    if not 1 <= value <= maximum:
        raise RepositoryRefError(f"{field} is out of range")
    return value


def page_number(value: object) -> int:
    """归一化页码，缺省为第 1 页。

    Args:
        value: 待归一化的页码原始值，``None``/空串表示缺省。

    Returns:
        1~``MAX_PAGE`` 范围内的页码。

    Raises:
        RepositoryRefError: 值不是整数或超出范围。
    """
    if value is None or value == "":
        return 1
    try:
        normalized = int(value) if not isinstance(value, bool) else 0
    except (TypeError, ValueError) as exc:
        raise RepositoryRefError("page must be an integer") from exc
    return _positive_int(normalized, "page", maximum=MAX_PAGE)


def page_size(value: object) -> int:
    """归一化页大小，缺省 30，上限 50。

    Args:
        value: 待归一化的页大小原始值，``None``/空串表示缺省。

    Returns:
        1~``MAX_PAGE_SIZE`` 范围内的页大小。

    Raises:
        RepositoryRefError: 值不是整数或超出范围。
    """
    if value is None or value == "":
        return DEFAULT_PAGE_SIZE
    try:
        normalized = int(value) if not isinstance(value, bool) else 0
    except (TypeError, ValueError) as exc:
        raise RepositoryRefError("limit must be an integer") from exc
    return _positive_int(normalized, "limit", maximum=MAX_PAGE_SIZE)


def commit_sha(value: object) -> str:
    """校验完整 commit SHA；短 SHA 与分支名一律拒绝。

    Args:
        value: 待校验的 commit SHA 原始值。

    Returns:
        小写规范化的完整 SHA（40 或 64 位十六进制）。

    Raises:
        RepositoryRefError: 值不是完整 commit SHA。
    """
    text = str(value or "").strip().lower()
    if not _COMMIT_SHA.fullmatch(text):
        raise RepositoryRefError("commit must be a full commit SHA")
    return text


def ref_name(value: object, *, default: str) -> str:
    """校验分支或 tag 名；缺省回退到仓库默认分支。

    Args:
        value: 待校验的引用名原始值，空值时使用 default。
        default: 回退用的默认分支名。

    Returns:
        合法的引用名。

    Raises:
        RepositoryRefError: 引用名含 ``..``、以 ``.lock`` 结尾或
            不符合字符集。
    """
    text = str(value or "").strip()
    if not text:
        text = str(default or "").strip()
    if not _REF.fullmatch(text) or ".." in text or text.endswith(".lock"):
        raise RepositoryRefError("ref is invalid")
    return text


def archive_path(value: object) -> str:
    """校验仓库内相对路径，拒绝绝对路径与任何 `..` 段。

    Args:
        value: 待校验的相对路径原始值，空值表示仓库根。

    Returns:
        合法的相对路径；空输入返回空串。

    Raises:
        RepositoryRefError: 路径超长、以 ``/`` 开头、含反斜杠或
            空/``.``/``..`` 路径段。
    """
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
    """把相对路径转成 Gitea contents API 的路径段。

    Args:
        path: 仓库内相对路径，空串表示仓库根。

    Returns:
        逐段 URL 编码后的路径；空输入返回空串。
    """
    return "/".join(_quote_segment(part) for part in path.split("/")) if path else ""


def _quote_segment(segment: str) -> str:
    """对单个路径段做百分号编码。

    Args:
        segment: 待编码的路径段。

    Returns:
        编码后的路径段。
    """
    from urllib.parse import quote

    return quote(segment, safe="")


def _branch_name(value: object) -> str:
    """校验分支名。

    Args:
        value: 待校验的分支名原始值。

    Returns:
        去除首尾空白后的分支名。

    Raises:
        RepositoryRefError: 分支名为空或超过 255 字符。
    """
    name = str(value or "").strip()
    if not name or len(name) > 255:
        raise RepositoryRefError("branch name is invalid")
    return name


def _commit_entry(item: object) -> dict:
    """从 Gitea 提交对象抽出面板需要的稳定字段。

    Args:
        item: Gitea 提交对象映射。

    Returns:
        含 sha/subject/message/author_name/author_email/committed_at/
        url 的稳定字段字典（各字段已截断到安全长度）。

    Raises:
        RepositoryRefError: 提交对象、commit 明细缺失或 sha 非法。
    """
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
    """从 Gitea contents 条目抽出树节点字段。

    Args:
        item: Gitea contents 条目映射。

    Returns:
        含 name/path/kind/size_bytes 的树节点字典。

    Raises:
        RepositoryRefError: 条目缺失 name 或 path。
    """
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


_TREE_MODE_CACHE_LIMIT = 256
_TREE_MODE_CACHE_TTL = 300


@lru_cache(maxsize=_TREE_MODE_CACHE_LIMIT)
def _tree_mode_slot(scope, organization, repository, sha, page):
    return {}


def _tree_mode_page(client, scope, organization, repository, sha, page):
    slot = _tree_mode_slot(scope, organization, repository, sha, page)
    cached = slot.get("page")
    if cached is not None and cached[0] > monotonic():
        return cached[1]

    payload = client.request("GET", f"/repos/{organization}/{repository}/git/trees/{sha}",
                             params={"recursive": False, "page": page, "per_page": 100})
    if type(payload) is not dict or type(payload.get("tree")) is not list:
        return None
    entries = payload["tree"]
    result = (
        {item["path"]: (str(item.get("mode") or ""), item.get("sha"))
         for item in reversed(entries) if type(item) is dict and isinstance(item.get("path"), str)},
        bool(payload.get("truncated")),
        bool(entries),
    )
    if (len(entries) <= 100 and ("page" not in payload or payload["page"] == page)
            and isinstance(payload.get("truncated", False), bool)
            and all(type(item) is dict and isinstance(item.get("path"), str)
                    and 0 < len(item["path"]) <= MAX_PATH_LENGTH
                    and item.get("mode") in {"040000", "40000", "100644", "100755", "120000", "160000"}
                    and isinstance(item.get("sha"), str) and _COMMIT_SHA.fullmatch(item["sha"].lower())
                    for item in entries)
            and len(result[0]) == len(entries)):
        slot["page"] = (monotonic() + _TREE_MODE_CACHE_TTL, result)
    return result


class RepositoryRefService:
    """按调用方绑定的只读仓库引用浏览。"""

    def __init__(self, *, client: GiteaClient, bindings):
        """初始化服务依赖。

        Args:
            client: Gitea API 客户端。
            bindings: 用户映射仓储，用于提交作者的账号关联。
        """
        self._client = client
        self._bindings = bindings

    def branches(self, binding: Mapping[str, object], *, page: int = 1, limit: int = DEFAULT_PAGE_SIZE) -> dict:
        """列出仓库分支；返回分页结果与默认分支。

        Args:
            binding: 仓库绑定映射，提供组织名与仓库名。
            page: 页码。
            limit: 页大小。

        Returns:
            含 list/page/limit/has_more/default_branch 的分页字典。

        Raises:
            RepositoryRefError: 分支列表响应非法或分支名非法。
        """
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
        """列出指定引用上的提交历史。

        提交作者仅在与本地用户映射（active 状态、用户名与 Gitea
        用户 ID 双重匹配）一致时才关联 ``author_user_id``；系统账号
        ``sm-scm-service`` 标记为 system。

        Args:
            binding: 仓库绑定映射。
            ref: 分支/tag/SHA 引用名。
            page: 页码。
            limit: 页大小。

        Returns:
            含 list/page/limit/has_more/ref 的分页字典。

        Raises:
            RepositoryRefError: 提交列表响应非法或提交条目非法。
        """
        organization, repository = self._coordinates(binding)
        payload = self._client.request(
            "GET",
            f"/repos/{organization}/{repository}/commits",
            params={"sha": ref, "page": page, "limit": limit},
        )
        if not isinstance(payload, list):
            raise RepositoryRefError("commit list response is invalid")
        # 预先提取全部候选 sm-u-<id> 并批量查询用户映射，消除循环内 N+1 查询
        candidate_uids: list[int] = []
        for item in payload:
            account = item.get("author") if isinstance(item, Mapping) else None
            if not isinstance(account, Mapping):
                continue
            login = account.get("login")
            if isinstance(login, str) and (m := re.fullmatch(r"sm-u-([1-9][0-9]{0,18})", login)):
                uid = int(m.group(1))
                if uid <= 2**31 - 1:
                    candidate_uids.append(uid)
        mappings: dict[int, object] = {}
        batch_getter = getattr(self._bindings, "get_user_mappings", None)
        if candidate_uids and callable(batch_getter):
            try:
                batch_result = batch_getter(tuple(dict.fromkeys(candidate_uids)))
                if isinstance(batch_result, Mapping):
                    for uid in candidate_uids:
                        mappings[uid] = batch_result.get(uid)
            except Exception:
                mappings = {}

        items = []
        for item in payload:
            entry = _commit_entry(item)
            # 不从提交邮箱或裸名字推断原生账号关联。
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
        """列出某个提交下指定目录的内容；文件则返回空目录加自身条目。

        Args:
            binding: 仓库绑定映射。
            commit: 完整 commit SHA。
            path: 目录相对路径，空串表示仓库根。

        Returns:
            含 commit/path/entries 的目录字典（目录优先排序）。

        Raises:
            RepositoryRefError: 目录响应非法或条目路径非法。
        """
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
        """返回有界的递归 Git 树分页，绝不返回 blob 内容。

        Args:
            binding: 仓库绑定映射。
            commit: 完整 commit SHA。
            page: 索引页码（1~``INDEX_MAX_PAGE``）。

        Returns:
            含 commit/path/entries/page/truncated 的分页字典。

        Raises:
            RepositoryRefError: 页码越界、索引响应非法、条目路径或
                size 非法。
        """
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
        """读取单个文件的只读内容；二进制与超限内容不返回正文。

        Args:
            binding: 仓库绑定映射。
            commit: 完整 commit SHA。
            path: 文件相对路径（必填）。

        Returns:
            含 path/size_bytes/encoding/content/kind/mode/editable
            的文件字典；二进制或超限时 content 为空串。

        Raises:
            RepositoryRefError: path 为空或文件响应非法。
        """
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
                    mode = self._file_mode(binding, organization, repository, commit, path)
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

    def _file_mode(self, binding: Mapping[str, object], organization: str, repository: str, commit: str, path: str) -> str:
        """沿路径逐段解析 Git 树条目，返回文件的 mode（不可读时为空串）。

        遍历不可变的 Git 树条目；contents API 会隐藏 symlink/gitlink 语义。

        Args:
            organization: Gitea 组织名。
            repository: Gitea 仓库名。
            commit: 完整 commit SHA。
            path: 文件相对路径。

        Returns:
            文件 mode（如 ``100644``）；路径任一段不可解析或中途
            出现非目录条目时返回空串。
        """
        scope_fn = getattr(self._client, "immutable_tree_cache_scope", None)
        provider_scope = scope_fn() if scope_fn is not None else self._client
        scope = (provider_scope, str(binding.get("project_id") or ""),
                 str(binding.get("code_repository_id") or ""))
        sha = commit_sha(commit)
        parts = path.split("/")
        for index, part in enumerate(parts):
            entry = None
            for page in range(1, 21):
                result = _tree_mode_page(self._client, scope, organization, repository, sha, page)
                if result is None:
                    return ""
                entries, truncated, has_entries = result
                entry = entries.get(part)
                if entry is not None or not truncated or not has_entries:
                    break
            if entry is None:
                return ""
            mode, entry_sha = entry
            if index == len(parts) - 1:
                return mode
            if mode not in {"040000", "40000"}:
                return ""
            sha = commit_sha(entry_sha)
        return ''

    def _coordinates(self, binding: Mapping[str, object]) -> tuple[str, str]:
        """从绑定映射提取（组织名, 仓库名）坐标。

        Args:
            binding: 仓库绑定映射。

        Returns:
            组织名与仓库名的二元组。

        Raises:
            RepositoryRefError: 绑定缺少组织名或仓库名。
        """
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
