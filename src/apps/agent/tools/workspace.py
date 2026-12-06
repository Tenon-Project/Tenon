"""会话工作区工具：按会话的虚拟文件系统（写三拆 + 搜索）+ 打包 + 临时签名链接。

工具集参照主流编码 agent 的文件工具设计（pi 的 edit 批量替换、codex
apply_patch 的上下文锚定、Claude Code 的 read-before-edit 与 Glob/Grep）：

- 写操作三拆：`workspace_create`（新建，存在即拒）、`workspace_edit`
  （批量精确片段替换，上下文锚定）、`workspace_replace`（整文件覆盖，
  可选 sha256 乐观锁）——意图明确，防误覆盖。
- 搜索两件：`workspace_glob`（按名找文件）、`workspace_search`（按
  内容/正则逐行搜，grep 语义）。
- 结构操作：`workspace_list`（列目录）、`workspace_mkdir`、
  `workspace_move`、`workspace_delete`。
- 交付：`workspace_read`（带 sha256 锚点）、`workspace_pack`（打 zip/
  tar.gz）、`workspace_share`（15 分钟签名下载链接）。

目录树由对象存储键前缀承载（见 `services.workspace` 的模块说明），本
文件只做参数装配与白名单校验，业务规则（配额、覆盖、防穿越、搜索上
限）全部在服务层。
"""
from __future__ import annotations

import base64
import binascii
from typing import Mapping

from src.apps.agent.services import workspace as workspace_service
from src.apps.agent.services.artifacts import ArtifactValidationError
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


MODULE_ID = "host.workspace"
CATEGORY = "workspace"

#: 文本写入的字节上限（文本内容来自模型上下文，太大既撑爆请求也没意义）。
MAX_TEXT_WRITE_BYTES = 1024 * 1024
#: base64 解码后的二进制写入上限。
MAX_BINARY_WRITE_BYTES = 8 * 1024 * 1024
#: 单次删除的路径数上限。
MAX_DELETE_PATHS = 10
#: 读取工具的字节上限。
MAX_READ_BYTES = 512 * 1024


def _reject_unknown(args: Mapping[str, object], allowed: frozenset[str]) -> None:
    """拒绝白名单之外的参数：工作区参数会进路径拼装，必须显式收敛。"""
    unknown = set(args) - set(allowed)
    if unknown:
        raise ValueError(f"未知参数: {', '.join(sorted(unknown))}")


def _path_arg(args: Mapping[str, object], key: str = "path") -> str:
    """取出路径参数并做第一道非空校验（真正的净化在服务层）。"""
    value = str(args.get(key) or "").strip()
    if not value:
        raise ValueError(f"必须提供 {key}")
    return value


def _session_arg(context: ToolContext) -> int:
    """会话主键；工作区只在会话上下文里可用。"""
    if context.session_id is None:
        raise ValueError("会话工作区只在会话内可用（缺少会话上下文）")
    return int(context.session_id)


def _decode_content(args: Mapping[str, object]) -> bytes:
    """按 encoding 装配待写入字节（text / base64，均带大小上限）。"""
    encoding = str(args.get("encoding") or "text").strip().lower()
    content = args.get("content")
    if content is None or str(content) == "":
        raise ValueError("必须提供 content（要写入的内容）")
    if encoding == "text":
        data = str(content).encode("utf-8")
        if len(data) > MAX_TEXT_WRITE_BYTES:
            raise ValueError(f"文本内容过大（上限 {MAX_TEXT_WRITE_BYTES // 1024} KB）")
        return data
    if encoding == "base64":
        try:
            data = base64.b64decode(str(content), validate=True)
        except (binascii.Error, ValueError) as error:
            raise ValueError("content 不是合法的 base64") from error
        if len(data) > MAX_BINARY_WRITE_BYTES:
            raise ValueError(
                f"解码后内容过大（上限 {MAX_BINARY_WRITE_BYTES // (1024 * 1024)} MB）",
            )
        return data
    raise ValueError("encoding 只支持 text 或 base64")


def _tool_create(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """在工作区创建一个新文件。"""
    _reject_unknown(args, frozenset({"path", "content", "encoding", "content_type"}))
    return dict(
        workspace_service.create_file(
            context.user,
            _session_arg(context),
            _path_arg(args),
            _decode_content(args),
            content_type=str(args.get("content_type") or ""),
        ),
    )


def _tool_replace(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """整文件覆盖一个已存在的文件。"""
    _reject_unknown(
        args, frozenset({"path", "content", "encoding", "content_type", "expected_sha256"}),
    )
    return dict(
        workspace_service.replace_file(
            context.user,
            _session_arg(context),
            _path_arg(args),
            _decode_content(args),
            content_type=str(args.get("content_type") or ""),
            expected_sha256=str(args.get("expected_sha256") or ""),
        ),
    )


def _tool_edit(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """对已存在的文本文件做批量精确片段替换。"""
    _reject_unknown(args, frozenset({"path", "edits"}))
    raw_edits = args.get("edits")
    if not isinstance(raw_edits, (list, tuple)) or not raw_edits:
        raise ValueError("必须提供 edits（替换数组，每项含 old_text/new_text）")
    if len(raw_edits) > 20:
        raise ValueError("edits 超过上限（单次最多 20 条），请分批编辑")
    edits: list[dict[str, object]] = []
    for item in raw_edits:
        if not isinstance(item, dict):
            raise ValueError("edits 的每项必须是含 old_text/new_text 的对象")
        edits.append({
            "old_text": item.get("old_text"),
            "new_text": item.get("new_text"),
            "replace_all": bool(item.get("replace_all") or False),
        })
    return dict(
        workspace_service.edit_file(
            context.user, _session_arg(context), _path_arg(args), edits,
        ),
    )


def _tool_read(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取工作区文件的开头内容。"""
    _reject_unknown(args, frozenset({"path", "max_bytes"}))
    max_bytes_arg = args.get("max_bytes")
    max_bytes = int(max_bytes_arg) if max_bytes_arg not in (None, "") else MAX_READ_BYTES
    if max_bytes < 1 or max_bytes > MAX_READ_BYTES:
        raise ValueError(f"max_bytes 必须在 1..{MAX_READ_BYTES} 之间")
    return dict(
        workspace_service.read_file(
            context.user, _session_arg(context), _path_arg(args), max_bytes=max_bytes,
        ),
    )


def _tool_list(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """列出工作区某目录的直接子项。"""
    _reject_unknown(args, frozenset({"path"}))
    return dict(
        workspace_service.list_directory(
            context.user, _session_arg(context), str(args.get("path") or "/"),
        ),
    )


def _tool_mkdir(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """创建目录。"""
    _reject_unknown(args, frozenset({"path"}))
    return dict(
        workspace_service.make_directory(context.user, _session_arg(context), _path_arg(args)),
    )


def _tool_glob(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """按通配模式找工作区文件。"""
    _reject_unknown(args, frozenset({"pattern", "path"}))
    pattern = str(args.get("pattern") or "").strip()
    if not pattern:
        raise ValueError("必须提供 pattern（通配模式，如 *.py）")
    return dict(
        workspace_service.glob_files(
            context.user,
            _session_arg(context),
            pattern,
            path_prefix=str(args.get("path") or ""),
        ),
    )


def _tool_search(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """按正则在文本文件内容里搜索。"""
    _reject_unknown(
        args,
        frozenset({"pattern", "path", "file_glob", "case_sensitive", "max_matches", "context_lines"}),
    )
    pattern = str(args.get("pattern") or "").strip()
    if not pattern:
        raise ValueError("必须提供 pattern（要搜索的文本或正则）")
    # 显式传 0/负数不能被 `or 100` 悄悄改值——与 _tool_read 的处理对齐。
    raw_max_matches = args.get("max_matches")
    max_matches = int(raw_max_matches) if raw_max_matches not in (None, "") else 100
    raw_context_lines = args.get("context_lines")
    context_lines = int(raw_context_lines) if raw_context_lines not in (None, "") else 0
    return dict(
        workspace_service.search_contents(
            context.user,
            _session_arg(context),
            pattern,
            path_prefix=str(args.get("path") or ""),
            file_glob=str(args.get("file_glob") or ""),
            case_sensitive=bool(args.get("case_sensitive") or False),
            max_matches=max_matches,
            context_lines=context_lines,
        ),
    )


def _tool_delete(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """删除工作区的文件或目录。"""
    _reject_unknown(args, frozenset({"paths", "recursive"}))
    raw_paths = args.get("paths")
    if not isinstance(raw_paths, (list, tuple)) or not raw_paths:
        raise ValueError("必须提供 paths（要删除的路径数组）")
    if len(raw_paths) > MAX_DELETE_PATHS:
        raise ValueError(f"paths 超过上限（单次最多 {MAX_DELETE_PATHS} 个），请分批删除")
    paths = [str(item).strip() for item in raw_paths]
    if any(not item for item in paths):
        raise ValueError("paths 里存在空路径")
    recursive = bool(args.get("recursive") or False)

    results: list[dict[str, object]] = []
    for path in paths:
        try:
            result = workspace_service.delete_entry(
                context.user, _session_arg(context), path, recursive=recursive,
            )
            results.append(dict(result))
        except (ArtifactValidationError, ValueError) as error:
            results.append({"path": path, "error": str(error)})
    return {
        "results": results,
        "deleted_files": sum(int(item.get("deleted_files") or 0) for item in results),
    }


def _tool_move(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """移动/重命名工作区的文件或目录。"""
    _reject_unknown(args, frozenset({"source", "target"}))
    source = str(args.get("source") or "").strip()
    target = str(args.get("target") or "").strip()
    if not source or not target:
        raise ValueError("必须提供 source 与 target")
    return dict(
        workspace_service.move_entry(context.user, _session_arg(context), source, target),
    )


def _tool_pack(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """把文件/目录打包成压缩包并返回临时下载链接。"""
    _reject_unknown(args, frozenset({"sources", "archive_path", "format"}))
    raw_sources = args.get("sources")
    if not isinstance(raw_sources, (list, tuple)) or not raw_sources:
        raise ValueError("必须提供 sources（要打包的文件或目录路径数组）")
    if len(raw_sources) > workspace_service.MAX_PACK_SOURCES:
        raise ValueError(f"sources 超过上限（单次最多 {workspace_service.MAX_PACK_SOURCES} 个）")
    sources = [str(item).strip() for item in raw_sources]
    if any(not item for item in sources):
        raise ValueError("sources 里存在空路径")
    archive_path = str(args.get("archive_path") or "").strip()
    if not archive_path:
        raise ValueError("必须提供 archive_path（压缩包在会话工作区里的落点路径）")
    return dict(
        workspace_service.pack_entries(
            context.user,
            _session_arg(context),
            sources,
            archive_path,
            archive_format=str(args.get("format") or "zip"),
        ),
    )


def _tool_share(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """为工作区文件签发临时下载链接。"""
    _reject_unknown(args, frozenset({"path"}))
    return dict(
        workspace_service.share_file(context.user, _session_arg(context), _path_arg(args)),
    )


_PATH_SCHEMA = {
    "type": "string",
    "description": "会话工作区内的相对路径，如 reports/summary.md；不允许 .. 或绝对路径",
    "minLength": 1,
    "maxLength": workspace_service.MAX_VFS_PATH_LENGTH,
}

_CONTENT_SCHEMA = {
    "type": "string",
    "description": "文件内容（文本或 base64）",
    "minLength": 1,
}

_ENCODING_SCHEMA = {
    "type": "string",
    "description": "内容编码",
    "enum": ["text", "base64"],
    "default": "text",
}

_CONTENT_TYPE_SCHEMA = {
    "type": "string",
    "description": "可选的内容类型；缺省按扩展名推断，未知类型按二进制流处理",
}

WORKSPACE_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="workspace_create",
        description=(
            "在当前会话工作区创建一个新文件（父目录自动成立），结果附带 "
            "15 分钟有效的下载链接。路径已存在时会拒绝——这是防误覆盖的保护："
            "整文件覆盖用 workspace_replace，局部修改用 workspace_edit。"
            "用户要你交付文件、报告、代码、数据导出等成果时用它。"
            "encoding=text 写 UTF-8 文本（≤1MB）；二进制用 encoding=base64（≤8MB）。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "path": _PATH_SCHEMA,
                "content": _CONTENT_SCHEMA,
                "encoding": _ENCODING_SCHEMA,
                "content_type": _CONTENT_TYPE_SCHEMA,
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.WRITE,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=60,
        handler=_tool_create,
    ),
    ToolSpec(
        name="workspace_edit",
        description=(
            "对工作区里已存在的文本文件做批量精确片段替换（参照编码 agent 的 "
            "edit 工具）：edits 每项 {old_text, new_text, replace_all?}，"
            "old_text 必须与文件内容逐字节一致且唯一（多处命中需加长片段或 "
            "replace_all）。先 workspace_read 拿准确片段；全部替换整体生效，"
            "任何一条不命中则整个调用失败。适合改局部、不动其余内容。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "path": _PATH_SCHEMA,
                "edits": {
                    "type": "array",
                    "description": "替换列表，按顺序应用",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_text": {
                                "type": "string",
                                "description": "要替换的原文片段（必须精确一致）",
                                "minLength": 1,
                            },
                            "new_text": {
                                "type": "string",
                                "description": "替换后的文本；空串表示删除片段",
                            },
                            "replace_all": {
                                "type": "boolean",
                                "description": "片段多处出现时是否全部替换",
                                "default": False,
                            },
                        },
                        "required": ["old_text", "new_text"],
                        "additionalProperties": False,
                    },
                    "minItems": 1,
                    "maxItems": 20,
                },
            },
            "required": ["path", "edits"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.WRITE,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=60,
        handler=_tool_edit,
    ),
    ToolSpec(
        name="workspace_replace",
        description=(
            "整文件覆盖工作区里已存在的文件（重写全部内容）。建议带 "
            "expected_sha256（来自 read/create/edit 的返回）做乐观锁：内容"
            "已变化时会被拒绝并提示重新 read。新建文件请用 workspace_create，"
            "局部修改用 workspace_edit。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "path": _PATH_SCHEMA,
                "content": _CONTENT_SCHEMA,
                "encoding": _ENCODING_SCHEMA,
                "content_type": _CONTENT_TYPE_SCHEMA,
                "expected_sha256": {
                    "type": "string",
                    "description": "可选：覆盖前期望的内容指纹（来自上次 read/create/edit）",
                    "maxLength": 64,
                },
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.WRITE,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=60,
        handler=_tool_replace,
    ),
    ToolSpec(
        name="workspace_read",
        description=(
            "读取工作区文件的开头内容做校验（文本返回原文，二进制只给元数据）。"
            "返回 sha256：编辑/覆盖前先读，replace 时把它传给 expected_sha256。"
            "内容按字节截断；配合 workspace_edit 前必须先读。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "path": _PATH_SCHEMA,
                "max_bytes": {
                    "type": "integer",
                    "description": "最多读取的字节数",
                    "default": 65536,
                    "minimum": 1,
                    "maximum": MAX_READ_BYTES,
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_read,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="workspace_list",
        description=(
            "列出当前会话工作区某目录的直接子项（目录与文件，含大小）。"
            "路径缺省为根目录；需要确认已有产物、组织结构时使用。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "要列出的目录路径；/ 表示根目录",
                    "default": "/",
                },
            },
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_list,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="workspace_mkdir",
        description=(
            "在会话工作区创建目录（重复创建幂等）。写文件不需要先建目录；"
            "只有需要保留空目录结构时才用本工具。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {"path": _PATH_SCHEMA},
            "required": ["path"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.WRITE,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_mkdir,
    ),
    ToolSpec(
        name="workspace_glob",
        description=(
            "按通配模式在工作区找文件（如 *.py、reports/*.md、**/*.json）。"
            "只返回文件；* 可跨目录匹配。不确定文件名时用它先定位。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "通配模式（fnmatch 语法，* 可跨目录）",
                    "minLength": 1,
                    "maxLength": 256,
                },
                "path": {
                    "type": "string",
                    "description": "可选：限定在此目录内查找",
                },
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_glob,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="workspace_search",
        description=(
            "在工作区的文本文件内容里按正则/文本搜索（grep 语义）：逐行匹配，"
            "返回文件、行号、命中行与可选上下文；二进制与超大文件自动跳过。"
            "用户要'找一下哪个文件里有…'、复查产物内容时使用。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "要搜索的文本或正则",
                    "minLength": 1,
                    "maxLength": 256,
                },
                "path": {
                    "type": "string",
                    "description": "可选：限定在此目录内搜索",
                },
                "file_glob": {
                    "type": "string",
                    "description": "可选：只搜文件名匹配该模式的文件（如 *.md）",
                },
                "case_sensitive": {
                    "type": "boolean",
                    "description": "是否大小写敏感",
                    "default": False,
                },
                "max_matches": {
                    "type": "integer",
                    "description": "最多返回的匹配行数",
                    "default": 100,
                    "minimum": 1,
                    "maximum": workspace_service.MAX_SEARCH_MATCHES,
                },
                "context_lines": {
                    "type": "integer",
                    "description": "每个匹配附带的前后上下文行数",
                    "default": 0,
                    "minimum": 0,
                    "maximum": workspace_service.MAX_SEARCH_CONTEXT_LINES,
                },
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=60,
        handler=_tool_search,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="workspace_delete",
        description=(
            "删除工作区的文件或目录。目录非空时必须显式 recursive=true 才会"
            "连带删除全部内容——这是危险操作，只在用户明确要求清理时使用。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "description": "要删除的路径数组（文件或目录）",
                    "items": _PATH_SCHEMA,
                    "minItems": 1,
                    "maxItems": MAX_DELETE_PATHS,
                },
                "recursive": {
                    "type": "boolean",
                    "description": "目录非空时是否连带删除全部内容",
                    "default": False,
                },
            },
            "required": ["paths"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.DANGER,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=120,
        handler=_tool_delete,
    ),
    ToolSpec(
        name="workspace_move",
        description=(
            "移动或重命名工作区的文件/目录（目录会整体搬移，后代文件路径"
            "级联更新）。用于整理产物结构；目标位置必须不存在。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "source": _PATH_SCHEMA,
                "target": _PATH_SCHEMA,
            },
            "required": ["source", "target"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.WRITE,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=120,
        handler=_tool_move,
    ),
    ToolSpec(
        name="workspace_pack",
        description=(
            "把若干文件/目录（目录递归包含全部内容）打包成 zip 或 tar.gz，"
            "写回工作区并返回 15 分钟有效的下载链接。用户要'打包给我'、"
            "交付多个文件、归档产物时使用；sources 里传文件或目录路径。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "sources": {
                    "type": "array",
                    "description": "要打包的文件或目录路径数组",
                    "items": _PATH_SCHEMA,
                    "minItems": 1,
                    "maxItems": workspace_service.MAX_PACK_SOURCES,
                },
                "archive_path": _PATH_SCHEMA,
                "format": {
                    "type": "string",
                    "description": "压缩格式",
                    "enum": list(workspace_service.ARCHIVE_FORMATS),
                    "default": "zip",
                },
            },
            "required": ["sources", "archive_path"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.WRITE,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=300,
        handler=_tool_pack,
    ),
    ToolSpec(
        name="workspace_share",
        description=(
            "为工作区里已有的文件签发一条 15 分钟有效的临时下载链接。"
            "用户重新要链接、或文件已存在只需交付时使用；目录要先打包再分享。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {"path": _PATH_SCHEMA},
            "required": ["path"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_share,
    ),
)


__all__ = [
    "MAX_BINARY_WRITE_BYTES",
    "MAX_DELETE_PATHS",
    "MAX_READ_BYTES",
    "MAX_TEXT_WRITE_BYTES",
    "MODULE_ID",
    "WORKSPACE_TOOLS",
]
