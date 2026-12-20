"""pip 依赖清单的结构化解析与安全接管。

T03 契约：依赖清单中的主镜像与附加镜像地址由面板识别并映射到获授权的
源组，不原样传给 pip；无法识别时停止安装。处理 ``-i`` / ``--index-url`` /
``--extra-index-url``（含等号写法）、续行、注释与哈希，保留版本约束、
extras 与 markers。原入口禁止的 VCS、任意路径、``--trusted-host`` 仍拒绝；
嵌套清单（``-r`` / ``-c``）支持递归验证、限制深度与检测环。
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from urllib.parse import urlsplit

MAX_NESTED_DEPTH = 4
"""嵌套清单（-r/-c）递归上限；更深视为恶意结构拒绝。"""

_RE_COMMENT = re.compile(r"(^|\s)#.*$")

# 源配置类选项（会被映射到源组，不透传 pip）
_RE_INDEX_OPT = re.compile(r"^\s*(-i|--index-url)\s*[= ]?\s*(\S+)\s*$", re.IGNORECASE)
_RE_EXTRA_INDEX_OPT = re.compile(r"^\s*(--extra-index-url)\s*[= ]?\s*(\S+)\s*$", re.IGNORECASE)
# find-links：本地目录（受控）与远程 URL（须登记）分开处理
_RE_FIND_LINKS_OPT = re.compile(r"^\s*(--find-links)\s*[= ]?\s*(\S+)\s*$", re.IGNORECASE)
# 嵌套清单
_RE_NESTED_R = re.compile(r"^\s*(-r|--requirement)\s*[= ]?\s*(\S+)\s*$", re.IGNORECASE)
_RE_NESTED_C = re.compile(r"^\s*(-c|--constraint)\s*[= ]?\s*(\S+)\s*$", re.IGNORECASE)
# 永久拒绝项（与 venv_manager._DANGEROUS_PATTERNS 同语义）
_RE_TRUSTED_HOST = re.compile(r"^\s*--trusted-host", re.IGNORECASE)
_RE_PROCESS_DEP_LINKS = re.compile(r"^\s*--process-dependency-links", re.IGNORECASE)
_RE_VCS = re.compile(r"[a-z][a-z0-9+.-]+\+://|^\s*(git|svn|hg|bzr)\+", re.IGNORECASE)
_RE_FILE_URL = re.compile(r"^\s*file://", re.IGNORECASE)

# 包声明行：name[extras] @ url 或 name[extras] 版本约束/markers/哈希。
# 无尾部的裸包名行合法（等价 name 不带约束）；但纯文字行因含空格词
# 无法整行匹配而被拒绝（name 组不吃空格，尾部组只接受约束语义开头）。
_RE_REQUIREMENT_LINE = re.compile(
    r"^\s*([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)\s*"  # name
    r"(\[[^\]]*\])?\s*"  # extras
    r"(?:@\s*(\S+))?"  # 直接 URL 引用（策略层校验是否已登记）
    r"\s*([=<>!~][^\s]*.*|;[^\s].*)?$",  # 版本约束 / marker 尾巴
    re.IGNORECASE,
)


class RequirementsError(ValueError):
    """清单解析失败：结构非法、永久拒绝项或嵌套超限/成环。"""

    def __init__(self, reason: str, line: str = "", path: str = "") -> None:
        """构造带定位信息的解析错误。

        Args:
            reason: 稳定业务原因（不含敏感值）。
            line: 出错的原始行（脱敏后由调用方决定是否展示）。
            path: 所在清单路径或虚拟名。
        """
        location = f"{path}:" if path else ""
        detail = f"{location}{line.strip()}" if line.strip() else line.strip()
        super().__init__(f"{reason}" + (f"（{detail}）" if detail else ""))
        self.reason = reason
        self.line = line
        self.path = path


def canonical_name(name: str) -> str:
    """PEP 503 规范名：小写，连续点/下划线/连字符归一为单个连字符。"""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclasses.dataclass(frozen=True)
class RequirementEntry:
    """单个依赖声明：名称、原始约束尾部与去注释后的原始行。

    ``raw_line`` 保留原文（含原有空格形态），重写时非直链行直接复用，
    保证「剥离源配置但语义保真」；直链行替换为受控引用占位。
    """

    name: str
    canonical: str
    extras: tuple[str, ...]
    raw_tail: str
    raw_line: str
    direct_url: str | None

    @property
    def has_version_constraint(self) -> bool:
        """是否携带版本约束（尾部含 =<>!~ 之一）。"""
        return any(ch in self.raw_tail for ch in "=<>!~")


@dataclasses.dataclass(frozen=True)
class ParsedRequirements:
    """一份（可能嵌套展开后的）清单的结构化结果。

    ``index_urls`` / ``extra_index_urls`` 不透传 pip，由策略层映射源组；
    ``find_links_dirs`` 是受控本地目录；``direct_urls`` 待 AllowedFileOrigin
    校验后改写为受控引用；``requirement_lines`` 为保留原始语义、已剥离
    源配置选项的重写行素材。
    """

    index_urls: tuple[str, ...] = ()
    extra_index_urls: tuple[str, ...] = ()
    find_links_dirs: tuple[str, ...] = ()
    find_links_urls: tuple[str, ...] = ()
    direct_urls: tuple[str, ...] = ()
    requirements: tuple[RequirementEntry, ...] = ()
    constraint_files: tuple[str, ...] = ()


def _strip_comment(line: str) -> str:
    """剥离单条物理行的行内注释（# 后全部内容）。

    pip 语义：注释在续行合并前逐物理行剥离——带 ``\\`` 的注释行
    不参与续行合并，其下一行仍是独立逻辑行。
    """
    return _RE_COMMENT.sub(lambda m: m.group(1), line).rstrip()


def _join_continuations(raw: str) -> Iterator[str]:
    """按 pip 语义合并续行：先剥注释、后合并反斜杠续行。

    注释行（含以 ``\\`` 结尾的注释）终止当前缓冲，避免
    ``# comment \\`` 静默吞掉下一行依赖。
    """
    buf: list[str] = []
    for physical in raw.splitlines():
        content = _strip_comment(physical)
        stripped = content.strip()
        if not buf and not stripped:
            continue
        if not content.endswith("\\"):
            if buf:
                yield " ".join(buf) + " " + stripped
                buf = []
            else:
                yield stripped
            continue
        # 以 \ 结尾的行继续缓冲（去除续行符本身）
        buf.append(content[:-1].rstrip())
    if buf:
        # 文件以续行符结尾：剩余缓冲作为不完整逻辑行产出，由解析层报错
        yield " ".join(buf)


def parse_requirements_text(
    text: str,
    *,
    path: str = "requirements.txt",
    loader: Callable[[str], str] | None = None,
    depth: int = 0,
    seen: frozenset[str] = frozenset(),
) -> ParsedRequirements:
    """解析清单文本为结构化结果；嵌套清单经 ``loader`` 递归展开。

    Args:
        text: 清单原始文本。
        path: 清单名（错误定位与环检测键）。
        loader: 给定嵌套清单名返回其文本的回调；为 None 时嵌套引用直接拒绝。
        depth: 当前递归深度。
        seen: 祖先清单名集合（环检测）。

    Returns:
        合并后的结构化结果。

    Raises:
        RequirementsError: 永久拒绝项、结构非法、嵌套超限或成环。
    """
    if depth > MAX_NESTED_DEPTH:
        raise RequirementsError("嵌套清单深度超限", path=path)

    result = ParsedRequirements()
    index_urls: list[str] = []
    extra_index_urls: list[str] = []
    find_links_dirs: list[str] = []
    find_links_urls: list[str] = []
    direct_urls: list[str] = []
    requirements: list[RequirementEntry] = []
    constraint_files: list[str] = []

    for logical in _join_continuations(text):
        line = logical
        if not line:
            continue

        if _RE_TRUSTED_HOST.match(line) or _RE_PROCESS_DEP_LINKS.match(line):
            raise RequirementsError("禁止的源信任选项", line=line, path=path)
        if _RE_VCS.search(line):
            raise RequirementsError("禁止的 VCS 来源", line=line, path=path)
        if _RE_FILE_URL.match(line):
            raise RequirementsError("禁止的本地 file:// 来源", line=line, path=path)

        if (m := _RE_INDEX_OPT.match(line)) is not None:
            url = m.group(2)
            _validate_https(url, line, path)
            index_urls.append(url)
            continue
        if (m := _RE_EXTRA_INDEX_OPT.match(line)) is not None:
            url = m.group(2)
            _validate_https(url, line, path)
            extra_index_urls.append(url)
            continue
        if (m := _RE_FIND_LINKS_OPT.match(line)) is not None:
            target = m.group(2)
            if target.startswith(("http://", "https://")):
                _validate_https(target, line, path)
                find_links_urls.append(target)
            else:
                # 本地目录交上层判定受控性；这里只做路径安全（禁穿越）
                if target.startswith(("/", "\\")) or ".." in target:
                    raise RequirementsError("find-links 本地路径非法", line=line, path=path)
                find_links_dirs.append(target)
            continue
        if (m := _RE_NESTED_R.match(line)) is not None:
            _absorb_nested(
                m.group(2), loader=loader, depth=depth, seen=seen, path=path,
                kind="requirement",
                index_out=index_urls, extra_out=extra_index_urls,
                dirs_out=find_links_dirs, urls_out=find_links_urls,
                direct_out=direct_urls, req_out=requirements,
            )
            continue
        if (m := _RE_NESTED_C.match(line)) is not None:
            name = m.group(2)
            if loader is None:
                raise RequirementsError("嵌套清单不可用（未提供读取器）", line=line, path=path)
            if name in seen or depth + 1 > MAX_NESTED_DEPTH:
                raise RequirementsError("嵌套约束文件成环或超限", line=line, path=path)
            # 约束文件同样递归验证（限深/检环），内容并入结构化结果
            nested_c = parse_requirements_text(
                loader(name),
                path=name,
                loader=loader,
                depth=depth + 1,
                seen=seen | {path},
            )
            index_urls.extend(nested_c.index_urls)
            extra_index_urls.extend(nested_c.extra_index_urls)
            find_links_dirs.extend(nested_c.find_links_dirs)
            find_links_urls.extend(nested_c.find_links_urls)
            direct_urls.extend(nested_c.direct_urls)
            requirements.extend(nested_c.requirements)
            constraint_files.append(name)
            continue

        # 普通依赖行：name[extras] (@url)? 尾部
        m = _RE_REQUIREMENT_LINE.match(line)
        if m is None:
            raise RequirementsError("无法识别的依赖行", line=line, path=path)
        name = m.group(1)
        extras_raw = m.group(3) or ""
        extras = tuple(
            canonical_name(e.strip())
            for e in extras_raw.strip("[]").split(",")
            if e.strip()
        ) if extras_raw else ()
        direct = m.group(4)
        if direct is not None:
            _validate_https(direct, line, path)
            direct_urls.append(direct)
        tail = (m.group(5) or "").strip()
        # 尾部黑名单：覆盖全部源配置与嵌套清单变体，与行首拦截同语义；
        # 短选项贴值形态（-iURL / -rFILE / -cFILE 无空格）同样拒绝
        if re.search(
            r"(^|\s)(-i|--index-url|--extra-index-url|--find-links|-r|--requirement|-c|--constraint|--trusted-host|--process-dependency-links)\b"
            r"|(^|\s)-[irc]\S+",
            tail,
            re.IGNORECASE,
        ):
            raise RequirementsError("依赖行内嵌套源配置", line=line, path=path)
        requirements.append(
            RequirementEntry(
                name=name,
                canonical=canonical_name(name),
                extras=extras,
                raw_tail=tail,
                raw_line=line,
                direct_url=direct,
            )
        )

    return ParsedRequirements(
        index_urls=tuple(index_urls),
        extra_index_urls=tuple(extra_index_urls),
        find_links_dirs=tuple(find_links_dirs),
        find_links_urls=tuple(find_links_urls),
        direct_urls=tuple(direct_urls),
        requirements=tuple(requirements),
        constraint_files=tuple(constraint_files),
    )


def _absorb_nested(
    name: str,
    *,
    loader: Callable[[str], str] | None,
    depth: int,
    seen: frozenset[str],
    path: str,
    kind: str,
    index_out: list[str],
    extra_out: list[str],
    dirs_out: list[str],
    urls_out: list[str],
    direct_out: list[str],
    req_out: list[RequirementEntry],
) -> None:
    """递归展开嵌套 requirements 清单并合并结果（环检测 + 限深）。"""
    if loader is None:
        raise RequirementsError("嵌套清单不可用（未提供读取器）", line=f"-r {name}", path=path)
    key = name.strip()
    if key in seen:
        raise RequirementsError("嵌套清单成环", line=f"-r {key}", path=path)
    nested_text = loader(key)
    nested = parse_requirements_text(
        nested_text,
        path=key,
        loader=loader,
        depth=depth + 1,
        seen=seen | {path},
    )
    index_out.extend(nested.index_urls)
    extra_out.extend(nested.extra_index_urls)
    dirs_out.extend(nested.find_links_dirs)
    urls_out.extend(nested.find_links_urls)
    direct_out.extend(nested.direct_urls)
    req_out.extend(nested.requirements)


def _validate_https(url: str, line: str, path: str) -> None:
    """校验来源 URL 必须是 https 且结构合法（http 一律拒绝）。"""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.netloc:
        raise RequirementsError("来源必须为 https 且含主机名", line=line, path=path)
    if parts.username or parts.password:
        # 凭证不得出现在 URL（任务单：禁止把秘密放 URL）
        raise RequirementsError("来源 URL 携带凭证", line=line, path=path)


def rewrite_requirement_lines(parsed: ParsedRequirements) -> tuple[str, ...]:
    """把结构化结果重写为可交给受控 pip 的清单行。

    版本约束、extras、markers 与哈希原样保留；源配置选项全部剥离
    （index/extra-index 由策略层映射源组，find-links 由受控引用替代）。
    直接 URL 引用保留占位 ``<name> @ <controlled-ref>``——由调用方
    在 AllowedFileOrigin 校验后替换为网关受控引用。
    """
    lines: list[str] = []
    for entry in parsed.requirements:
        if entry.direct_url is not None:
            lines.append(f"{entry.raw_line.split('@', 1)[0].rstrip()} @ <controlled-ref:{entry.canonical}>")
        else:
            # 原行已剥离源配置；直接复用保真（空格形态、markers、哈希原样）
            lines.append(entry.raw_line)
    return tuple(lines)
