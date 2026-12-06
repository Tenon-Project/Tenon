"""个人扩展安装：来源校验、有界下载与单事务安装。

面向「用户从任意公开 Git 仓库或 HTTPS 地址安装个人 Skill/MCP」：

- **来源只允许公开 https**：不接受 SSH、内嵌凭据、本地/回环/私网目标
  （复用 `apps.core.validation.network_rules` 的公网解析）；个人安装
  不携带任何凭据——需要鉴权的私有源不属于本能力。
- **安装不执行仓库内容**：只读取声明文件（`skill.json` / `mcp.json`），
  不运行仓库脚本、不安装包、不写面板可执行路径（capabilities-plan
  「个人安装不执行面板宿主上的仓库脚本或包管理命令」）。
- **下载与安装分离**：worker 先有界下载到临时目录（限制大小、文件数、
  解压总量，拒链接与路径穿越），校验通过后在单个事务内落库；任何一步
  失败都清理临时目录，不留半安装状态。
- **任务即状态**：`AgentJob` 保存 owner、来源、类型、阶段与结果；API
  只校验并创建任务，提交后入 worker 队列。
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from src.apps.core.validation.network_rules import SSRFBlockedError, assert_outbound_url

#: 支持的声明文件名（仓库根或压缩包根）。
MANIFEST_FILENAMES = ("skill.json", "mcp.json")

#: 下载响应体上限（超出即失败，防压缩炸弹与磁盘打满）。
MAX_DOWNLOAD_BYTES = 8 * 1024 * 1024

#: 解压后的总字节上限。
MAX_EXTRACTED_BYTES = 32 * 1024 * 1024

#: 压缩包内文件数上限。
MAX_ARCHIVE_ENTRIES = 512

#: 单个解压文件上限。
MAX_ENTRY_BYTES = 4 * 1024 * 1024

#: 声明文件大小上限。
MAX_MANIFEST_BYTES = 64 * 1024

#: 标识格式：与现有 AgentSkill.skill_key / AgentMcpServer.server_key 对齐。
_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,99}$")

#: 受支持的归档后缀（来源形态判定）。
ARCHIVE_SUFFIXES = (".zip", ".tar.gz", ".tgz")


class InstallValidationError(ValueError):
    """来源或声明不满足安装策略。"""


@dataclass(frozen=True)
class InstallRequest:
    """一次安装请求的规范化输入。"""

    kind: str
    """扩展类型：``skill`` 或 ``mcp``。"""

    source_url: str
    """公开 https 地址（Git 仓库或压缩包直链）。"""

    key: str
    """安装后的标识（个人作用域内唯一）。"""

    display_name: str
    """展示名称。"""

    idempotency_key: str
    """幂等键；重复提交返回同一任务。"""


@dataclass(frozen=True)
class ParsedManifest:
    """从来源中解析出的安装声明。"""

    key: str
    display_name: str
    description: str
    instructions: str
    allowed_tools: tuple[str, ...]
    endpoint_url: str
    tools: tuple[Mapping[str, object], ...]
    source_digest: str


def validate_install_request(kind: str, source_url: str, key: str, display_name: str, idempotency_key: str) -> InstallRequest:
    """校验安装请求的对外契约。

    Parameters
    ----------
    kind:
        扩展类型，仅接受 ``skill`` / ``mcp``。
    source_url:
        来源地址；必须公网 https，禁内嵌凭据与本地协议；形态限于
        声明文件直链或 zip/tar.gz 压缩包（Git 仓库根地址没有通用
        的声明发现协议，不接受）。
    key:
        安装标识；个人作用域唯一，格式与既有键一致。
    display_name:
        展示名称。
    idempotency_key:
        幂等键，必填。

    Returns
    -------
    InstallRequest
        规范化后的请求。

    Raises
    ------
    InstallValidationError
        任一字段不满足策略。
    """
    normalized_kind = str(kind or "").strip()
    if normalized_kind not in ("skill", "mcp"):
        raise InstallValidationError("安装类型仅支持 skill 或 mcp")
    raw_url = str(source_url or "").strip()
    if not raw_url:
        raise InstallValidationError("必须提供安装来源地址")
    parsed = urlsplit(raw_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise InstallValidationError("安装来源必须是 https 地址")
    if parsed.username is not None or parsed.password is not None:
        raise InstallValidationError("安装来源不能携带凭据")
    lowered = raw_url.lower()
    manifest_name = MANIFEST_FILENAMES[0] if normalized_kind == "skill" else MANIFEST_FILENAMES[1]
    if not lowered.endswith(ARCHIVE_SUFFIXES) and not lowered.endswith(manifest_name):
        raise InstallValidationError(
            f"来源必须是 {manifest_name} 声明直链或 zip/tar.gz 压缩包；Git 仓库根地址请改用其声明文件链接",
        )
    try:
        assert_outbound_url(raw_url, allow_schemes=("https",))
    except SSRFBlockedError as error:
        raise InstallValidationError(f"安装来源不被允许: {error}") from error
    normalized_key = str(key or "").strip()
    if not _KEY_RE.fullmatch(normalized_key):
        raise InstallValidationError("安装标识只能包含小写字母、数字、连字符和下划线")
    name = str(display_name or "").strip()
    if not name or len(name) > 200:
        raise InstallValidationError("展示名称不能为空且不超过 200 字符")
    token = str(idempotency_key or "").strip()
    if not token or len(token) > 128:
        raise InstallValidationError("必须提供有效的幂等键")
    return InstallRequest(
        kind=normalized_kind,
        source_url=raw_url,
        key=normalized_key,
        display_name=name,
        idempotency_key=token,
    )


def _reject_unsafe_member(name: str) -> PurePosixPath:
    """拒绝绝对路径、路径穿越与链接成员。

    Parameters
    ----------
    name:
        归档成员名。

    Returns
    -------
    PurePosixPath
        规范化后的相对路径。

    Raises
    ------
    InstallValidationError
        成员名不安全。
    """
    if not name or name.startswith("/") or "\\" in name:
        raise InstallValidationError("归档包含不安全的路径")
    path = PurePosixPath(name)
    if any(part in ("..", "") for part in path.parts) or path.is_absolute():
        raise InstallValidationError("归档包含路径穿越成员")
    return path


def parse_manifest(kind: str, content: bytes, *, source_digest: str) -> ParsedManifest:
    """解析并校验安装声明。

    Parameters
    ----------
    kind:
        扩展类型；决定必需字段（skill 要指令、mcp 要地址）。
    content:
        声明文件字节。
    source_digest:
        来源内容摘要，写入安装记录供追溯。

    Returns
    -------
    ParsedManifest
        规范化声明。

    Raises
    ------
    InstallValidationError
        声明缺失、格式错误或字段不满足约束。
    """
    if len(content) > MAX_MANIFEST_BYTES:
        raise InstallValidationError("声明文件过大")
    try:
        document = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InstallValidationError("声明文件不是合法 JSON") from error
    if not isinstance(document, dict):
        raise InstallValidationError("声明文件必须是 JSON 对象")
    key = str(document.get("key") or "").strip()
    if not _KEY_RE.fullmatch(key):
        raise InstallValidationError("声明中的安装标识格式不合法")
    display_name = str(document.get("display_name") or key)[:200]
    description = str(document.get("description") or "")[:4000]
    allowed_tools = document.get("allowed_tools") or ()
    if not isinstance(allowed_tools, (list, tuple)) or any(not isinstance(item, str) for item in allowed_tools):
        raise InstallValidationError("声明的工具列表格式不合法")
    if len(allowed_tools) > 100:
        raise InstallValidationError("声明的工具过多")
    instructions = str(document.get("instructions") or "")
    endpoint_url = str(document.get("endpoint_url") or "").strip()
    tools = document.get("tools") or ()
    if not isinstance(tools, (list, tuple)) or any(not isinstance(item, dict) for item in tools):
        raise InstallValidationError("声明的 MCP 工具列表格式不合法")
    if kind == "skill":
        if not instructions.strip() or len(instructions) > 32000:
            raise InstallValidationError("Skill 声明缺少指令正文或正文过长")
    else:
        if not endpoint_url:
            raise InstallValidationError("MCP 声明缺少服务地址")
        if urlsplit(endpoint_url).scheme != "https":
            raise InstallValidationError("MCP 服务地址必须是 https")
        try:
            assert_outbound_url(endpoint_url, allow_schemes=("https",))
        except SSRFBlockedError as error:
            raise InstallValidationError(f"MCP 服务地址不被允许: {error}") from error
    return ParsedManifest(
        key=key,
        display_name=display_name,
        description=description,
        instructions=instructions,
        allowed_tools=tuple(str(item) for item in allowed_tools),
        endpoint_url=endpoint_url,
        tools=tuple(dict(item) for item in tools),
        source_digest=source_digest,
    )


def extract_manifest_from_archive(kind: str, archive: bytes, *, source_digest: str) -> ParsedManifest:
    """从压缩包中取出声明文件并解析。

    只认归档根或单层目录下的 `skill.json` / `mcp.json`；拒链接、拒穿越、
    拒超限。整个函数不执行归档内任何可执行内容。

    Parameters
    ----------
    kind:
        扩展类型。
    archive:
        压缩包字节（zip 或 tar.gz）。
    source_digest:
        来源摘要。

    Returns
    -------
    ParsedManifest
        解析后的声明。

    Raises
    ------
    InstallValidationError
        归档结构不满足约束或找不到声明。
    """
    manifest_name = MANIFEST_FILENAMES[0] if kind == "skill" else MANIFEST_FILENAMES[1]
    wanted: bytes | None = None
    for name, declared_size, payload in _iter_archive_members(archive):
        # 纵深防御：well-formed 归档不会触发（zipfile 按 local header
        # 解压并校验 CRC，少报大小会被 BadZipFile 拒绝；tar 以 header
        # size 为准），炸弹实际由读前的总量/单条目预检拦住。这里保留
        # 一致性断言，防止未来换成信任声明的读取路径。
        if len(payload) > declared_size:
            raise InstallValidationError("归档成员实际大小超过声明")
        path = _reject_unsafe_member(name)
        if path.parts[-1] == manifest_name and len(path.parts) <= 2:
            wanted = payload
    if wanted is None:
        raise InstallValidationError(f"归档中未找到 {manifest_name}")
    return parse_manifest(kind, wanted, source_digest=source_digest)


def _iter_archive_members(archive: bytes):
    """统一遍历 zip 与 tar.gz 成员，产出 ``(名称, 声明大小)`` 再读字节。

    条目数与总量在**读取之前**按声明大小预检：否则 512 个 4MB 成员
    要全部读进内存后才在第 513 个触发上限，峰值内存接近总量上限
    而不是被尽早截断。zip 的符号链接成员（external_attr 高 16 位为
    `S_IFLNK`）显式拒绝——本实现虽不落盘，但链接语义不应进入
    后续处理。
    """
    if len(archive) > MAX_DOWNLOAD_BYTES:
        raise InstallValidationError("安装包超过大小限制")
    if archive[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            infos = [info for info in bundle.infolist() if not info.is_dir()]
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise InstallValidationError("归档文件过多")
            if sum(info.file_size for info in infos) > MAX_EXTRACTED_BYTES:
                raise InstallValidationError("归档解压后总大小超限")
            for info in infos:
                if info.file_size > MAX_ENTRY_BYTES:
                    raise InstallValidationError("归档内单个文件过大")
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise InstallValidationError("归档包含符号链接成员")
                yield info.filename, info.file_size, bundle.read(info)
        return
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
        # 计数式迭代 + 提前 bail：tar 的成员头逐个流式读出，不物化整个
        # 成员表——高放大比归档（百万级空成员）会在第 513 个即被拒，
        # 而不是先花数秒与数百 MB 建完整表再判定。
        entries = 0
        total = 0
        for member in bundle:
            entries += 1
            if entries > MAX_ARCHIVE_ENTRIES:
                raise InstallValidationError("归档文件过多")
            total += member.size
            if total > MAX_EXTRACTED_BYTES:
                raise InstallValidationError("归档解压后总大小超限")
            if not member.isfile():
                raise InstallValidationError("归档包含非普通文件成员")
            if member.size > MAX_ENTRY_BYTES:
                raise InstallValidationError("归档内单个文件过大")
            extracted = bundle.extractfile(member)
            if extracted is None:
                raise InstallValidationError("归档成员无法读取")
            yield member.name, member.size, extracted.read()


def request_digest(kind: str, source_url: str, key: str, display_name: str = "") -> str:
    """安装请求摘要（幂等与审计关联用）。

    `display_name` 参与摘要：用户改显示名称重提同一 `idempotency_key`
    时应重新执行，而不是命中旧任务被静默丢弃。
    """
    payload = json.dumps({"kind": kind, "source_url": source_url, "key": key, "display_name": display_name}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


__all__ = [
    "InstallRequest",
    "InstallValidationError",
    "MAX_DOWNLOAD_BYTES",
    "ParsedManifest",
    "extract_manifest_from_archive",
    "parse_manifest",
    "request_digest",
    "validate_install_request",
]
