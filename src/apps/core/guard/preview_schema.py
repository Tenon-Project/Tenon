"""Guard 预览数据清洗、裁剪、脱敏与插件输入严格解析。"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from src.apps.core.guard.contracts import (
    CodeBlock,
    DangerSpan,
    Diff,
    DryRunResult,
    FileRef,
    FilesBlock,
    Headline,
    ImpactBlock,
    ImpactFactor,
    KeyValues,
    Link,
    PlanBlock,
    PlanStep,
    PreviewBlock,
    PreviewBundle,
    ResourceList,
    Risk,
    RiskNote,
    Summary,
    TargetRef,
    TargetsBlock,
    ToolArgItem,
    ToolArgsBlock,
)
from src.util.logger import Log

MAX_PREVIEW_TEXT_LENGTH = 8192
MAX_TARGETS_ITEMS = 50
REDACTED_VALUE = "••••"
SENSITIVE_KEY_PATTERN = re.compile(
    r"(?i)(token|password|passwd|pwd|secret|api[-_]?key|private[-_]?key|access[-_]?key|authorization|credential|jwt|cookie|bearer|basic[-_]?auth|auth[-_]?header|connection[-_]?string)"
)
_TEXT_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r'(?i)("(?:password|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key)"\s*:\s*)"[^"]+"'
        ),
        rf'\1"{REDACTED_VALUE}"',
    ),
    (
        re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{6,}"),
        rf"\1 {REDACTED_VALUE}",
    ),
    (
        re.compile(r"(?i)\b(basic)\s+[A-Za-z0-9+/=]{8,}"),
        rf"\1 {REDACTED_VALUE}",
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key)\s*=\s*([^\s\"'`;|&]+)"
        ),
        rf"\1={REDACTED_VALUE}",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"), f"sk-{REDACTED_VALUE}"),
    (re.compile(r"\b(gh[pousr]_)[A-Za-z0-9]{8,}"), rf"\1{REDACTED_VALUE}"),
)

ALLOWED_BLOCK_TYPES = frozenset(
    {
        "summary",
        "key_values",
        "code",
        "resources",
        "diff",
        "dry_run",
        "risk",
        "link",
        "targets",
        "files",
        "plan",
        "impact",
        "tool_args",
    }
)


def _clip(value: object, limit: int = MAX_PREVIEW_TEXT_LENGTH) -> str:
    """把文本裁剪到预览长度上限。"""
    return str(value)[:limit]


def _clip_optional(value: object, limit: int = MAX_PREVIEW_TEXT_LENGTH) -> str | None:
    """可选文本字段裁剪，None 保持不变。"""
    if value is None:
        return None
    return str(value)[:limit]


def is_sensitive_preview_key(key: str) -> bool:
    """判断预览字段名是否属于凭据敏感键。"""
    return bool(SENSITIVE_KEY_PATTERN.search(str(key)))


def _sanitize_text_value(text: str) -> str:
    """对文本值中的内联明文凭据（Bearer/sk-/ghp_/JSON 密钥字段等）做兜底脱敏。"""
    if not text:
        return text
    cleaned = str(text)
    for pattern, replacement in _TEXT_SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def _sanitize_headline(headline: Headline | None) -> Headline | None:
    """清洗顶部摘要标题。"""
    if headline is None:
        return None
    return Headline(
        action=_clip(headline.action),
        object_kind=_clip(headline.object_kind),
        count=int(headline.count) if headline.count is not None else None,
        object_label=_clip_optional(headline.object_label),
    )


def _sanitize_block(block: PreviewBlock) -> PreviewBlock:
    """按具体区块类型显式执行裁剪与脱敏。"""
    if isinstance(block, Summary):
        return Summary(text=_clip(block.text))

    if isinstance(block, KeyValues):
        existing_redacted = {_clip(item) for item in block.redacted_keys}
        sanitized_items: list[tuple[str, str]] = []
        redacted_order: list[str] = [_clip(item) for item in block.redacted_keys]
        for key, value in block.items:
            k = _clip(key)
            if is_sensitive_preview_key(k) or k in existing_redacted:
                sanitized_items.append((k, REDACTED_VALUE))
                redacted_order.append(k)
            else:
                sanitized_items.append((k, _clip(_sanitize_text_value(str(value)))))
        return KeyValues(
            items=tuple(sanitized_items),
            redacted_keys=tuple(dict.fromkeys(redacted_order)),
        )

    if isinstance(block, CodeBlock):
        raw_code = str(block.code)
        sanitized_code = _sanitize_text_value(raw_code)
        code = _clip(sanitized_code if sanitized_code != raw_code else raw_code)
        code_len = len(code)
        spans: list[DangerSpan] = []
        for span in block.danger_spans:
            start = max(0, min(int(span.start), code_len))
            end = max(start, min(int(span.end), code_len))
            if end > start:
                spans.append(
                    DangerSpan(start=start, end=end, reason=_clip(span.reason))
                )
        return CodeBlock(
            code=code,
            language=_clip(block.language),
            danger_spans=tuple(spans),
        )

    if isinstance(block, ResourceList):
        return ResourceList(
            kind=_clip(block.kind),
            items=tuple(_clip(item) for item in block.items),
        )

    if isinstance(block, Diff):
        return Diff(
            before=_clip(_sanitize_text_value(str(block.before))),
            after=_clip(_sanitize_text_value(str(block.after))),
        )

    if isinstance(block, DryRunResult):
        return DryRunResult(
            ok=bool(block.ok),
            output=_clip(_sanitize_text_value(str(block.output))),
        )

    if isinstance(block, RiskNote):
        return RiskNote(risk=Risk.parse(block.risk), message=_clip(block.message))

    if isinstance(block, Link):
        return Link(label=_clip(block.label), url=_clip(block.url))

    if isinstance(block, TargetsBlock):
        raw_items = tuple(block.items)
        real_total = max(int(block.total), len(raw_items))
        clipped_items = tuple(
            TargetRef(
                id=_clip(item.id),
                label=_clip(item.label),
                status=_clip(item.status),
                note=_clip(item.note),
            )
            for item in raw_items[:MAX_TARGETS_ITEMS]
        )
        return TargetsBlock(
            kind=_clip(block.kind),
            items=clipped_items,
            total=real_total,
        )

    if isinstance(block, FilesBlock):
        return FilesBlock(
            items=tuple(
                FileRef(
                    name=_clip(item.name),
                    size=max(0, int(item.size)),
                    dest_path=_clip(item.dest_path),
                    overwrite=bool(item.overwrite),
                    sha256_short=_clip(item.sha256_short),
                )
                for item in block.items
            )
        )

    if isinstance(block, ImpactBlock):
        return ImpactBlock(
            reversible=bool(block.reversible),
            undo_window_s=(
                int(block.undo_window_s) if block.undo_window_s is not None else None
            ),
            factors=tuple(
                ImpactFactor(
                    label_key=_clip(factor.label_key),
                    risk=Risk.parse(factor.risk),
                    detail=_clip(factor.detail),
                )
                for factor in block.factors
            ),
        )

    if isinstance(block, ToolArgsBlock):
        sanitized_args: list[ToolArgItem] = []
        for item in block.args:
            k = _clip(item.key)
            redacted = bool(item.redacted) or is_sensitive_preview_key(k)
            val = REDACTED_VALUE if redacted else _clip(_sanitize_text_value(str(item.value)))
            sanitized_args.append(ToolArgItem(key=k, value=val, redacted=redacted))
        return ToolArgsBlock(
            tool_name=_clip(block.tool_name),
            tool_title=_clip(block.tool_title),
            args=tuple(sanitized_args),
            rationale=_clip(block.rationale),
        )

    if isinstance(block, PlanBlock):
        return PlanBlock(
            steps=tuple(
                PlanStep(
                    label=_clip(step.label),
                    detail=_clip(step.detail),
                    at=_clip_optional(step.at),
                    batch=int(step.batch) if step.batch is not None else None,
                )
                for step in block.steps
            ),
            strategy=_clip(block.strategy),
        )

    raise ValueError(f"未知的预览区块类型: {type(block).__name__}")


def sanitize_preview_bundle(bundle: PreviewBundle | None) -> PreviewBundle | None:
    """裁剪、截断并脱敏 PreviewBundle，防止超大载荷或凭据泄露；坏块安全丢弃。"""
    if bundle is None:
        return None
    if not isinstance(bundle, PreviewBundle):
        raise TypeError(f"期望 PreviewBundle，实际收到 {type(bundle).__name__}")
    sanitized_blocks: list[PreviewBlock] = []
    for idx, block in enumerate(bundle.blocks):
        try:
            sanitized_blocks.append(_sanitize_block(block))
        except Exception as exc:
            Log.warning(
                f"Guard 预览区块清洗失败并丢弃 index={idx} type={type(block).__name__}: {exc}"
            )
    return PreviewBundle(
        version=int(bundle.version),
        headline=_sanitize_headline(bundle.headline),
        blocks=tuple(sanitized_blocks),
    )


def _reject_unknown_keys(
    mapping: Mapping[str, object],
    allowed: frozenset[str],
    *,
    context: str,
) -> None:
    """严格拒绝未知键。"""
    unknown = set(mapping.keys()) - allowed
    if unknown:
        raise ValueError(f"{context} 包含未知字段: {', '.join(sorted(map(str, unknown)))}")


def _require_str(mapping: Mapping[str, object], key: str, *, context: str) -> str:
    """读取必填字符串字段。"""
    if key not in mapping:
        raise ValueError(f"{context} 缺少必填字段: {key}")
    value = mapping[key]
    if not isinstance(value, str):
        raise ValueError(f"{context}.{key} 必须是字符串")
    return value


def _optional_str(
    mapping: Mapping[str, object],
    key: str,
    default: str = "",
    *,
    context: str,
) -> str:
    """读取可选字符串字段。"""
    if key not in mapping or mapping[key] is None:
        return default
    value = mapping[key]
    if not isinstance(value, str):
        raise ValueError(f"{context}.{key} 必须是字符串")
    return value


def _require_int(value: object, *, field: str) -> int:
    """严格校验整数（拒绝 bool 与字符串）。"""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} 必须是整数")
    return value


def _optional_int(
    mapping: Mapping[str, object],
    key: str,
    default: int | None = None,
    *,
    context: str,
) -> int | None:
    """读取可选整数字段。"""
    if key not in mapping or mapping[key] is None:
        return default
    return _require_int(mapping[key], field=f"{context}.{key}")


def _require_bool(value: object, *, field: str) -> bool:
    """严格校验布尔值。"""
    if not isinstance(value, bool):
        raise ValueError(f"{field} 必须是布尔值")
    return value


def _optional_bool(
    mapping: Mapping[str, object],
    key: str,
    default: bool = False,
    *,
    context: str,
) -> bool:
    """读取可选布尔字段。"""
    if key not in mapping:
        return default
    return _require_bool(mapping[key], field=f"{context}.{key}")


def _require_sequence(value: object, *, field: str) -> Sequence[object]:
    """要求序列类型（拒绝字符串/字节/映射）。"""
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} 必须是数组")
    return value


def _parse_risk(value: object, *, field: str) -> Risk:
    """严格解析风险等级（拒绝 bool）。"""
    if isinstance(value, bool):
        raise ValueError(f"{field} 不能是布尔值")
    return Risk.parse(value)


def _parse_headline(raw: object) -> Headline | None:
    """解析并校验可选 headline 字典。"""
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ValueError("headline 必须是对象")
    _reject_unknown_keys(
        raw,
        frozenset({"action", "object_kind", "count", "object_label"}),
        context="headline",
    )
    action = _require_str(raw, "action", context="headline")
    object_kind = _require_str(raw, "object_kind", context="headline")
    count = _optional_int(raw, "count", None, context="headline")
    if count is not None and count < 0:
        raise ValueError("headline.count 不能为负数")
    object_label: str | None = None
    if "object_label" in raw and raw["object_label"] is not None:
        if not isinstance(raw["object_label"], str):
            raise ValueError("headline.object_label 必须是字符串或 null")
        object_label = raw["object_label"]
    return Headline(
        action=action,
        object_kind=object_kind,
        count=count,
        object_label=object_label,
    )


def _parse_block(raw: object, index: int) -> PreviewBlock:
    """严格解析单个预览 block 字典。"""
    ctx = f"blocks[{index}]"
    if not isinstance(raw, Mapping):
        raise ValueError(f"{ctx} 必须是对象")
    block_type = _require_str(raw, "type", context=ctx)
    if block_type not in ALLOWED_BLOCK_TYPES:
        raise ValueError(f"{ctx} 包含未知类型: {block_type!r}")

    if block_type == "summary":
        _reject_unknown_keys(raw, frozenset({"type", "text"}), context=ctx)
        return Summary(text=_require_str(raw, "text", context=ctx))

    if block_type == "key_values":
        _reject_unknown_keys(
            raw, frozenset({"type", "items", "redacted_keys"}), context=ctx
        )
        if "items" not in raw:
            raise ValueError(f"{ctx} 缺少必填字段: items")
        raw_items = _require_sequence(raw["items"], field=f"{ctx}.items")
        pairs: list[tuple[str, str]] = []
        for idx, entry in enumerate(raw_items):
            seq = _require_sequence(entry, field=f"{ctx}.items[{idx}]")
            if len(seq) != 2 or not isinstance(seq[0], str) or not isinstance(seq[1], str):
                raise ValueError(f"{ctx}.items[{idx}] 必须是 [string, string]")
            pairs.append((seq[0], seq[1]))
        redacted_keys: list[str] = []
        if "redacted_keys" in raw and raw["redacted_keys"] is not None:
            raw_rk = _require_sequence(
                raw["redacted_keys"], field=f"{ctx}.redacted_keys"
            )
            for idx, item in enumerate(raw_rk):
                if not isinstance(item, str):
                    raise ValueError(f"{ctx}.redacted_keys[{idx}] 必须是字符串")
                redacted_keys.append(item)
        return KeyValues(items=tuple(pairs), redacted_keys=tuple(redacted_keys))

    if block_type == "code":
        _reject_unknown_keys(
            raw, frozenset({"type", "code", "language", "danger_spans"}), context=ctx
        )
        code = _require_str(raw, "code", context=ctx)
        language = _optional_str(raw, "language", "", context=ctx)
        spans: list[DangerSpan] = []
        if "danger_spans" in raw and raw["danger_spans"] is not None:
            raw_spans = _require_sequence(
                raw["danger_spans"], field=f"{ctx}.danger_spans"
            )
            for idx, item in enumerate(raw_spans):
                s_ctx = f"{ctx}.danger_spans[{idx}]"
                if not isinstance(item, Mapping):
                    raise ValueError(f"{s_ctx} 必须是对象")
                _reject_unknown_keys(
                    item, frozenset({"start", "end", "reason"}), context=s_ctx
                )
                if "start" not in item or "end" not in item:
                    raise ValueError(f"{s_ctx} 缺少 start 或 end")
                spans.append(
                    DangerSpan(
                        start=_require_int(item["start"], field=f"{s_ctx}.start"),
                        end=_require_int(item["end"], field=f"{s_ctx}.end"),
                        reason=_require_str(item, "reason", context=s_ctx),
                    )
                )
        return CodeBlock(code=code, language=language, danger_spans=tuple(spans))

    if block_type == "resources":
        _reject_unknown_keys(raw, frozenset({"type", "kind", "items"}), context=ctx)
        kind = _require_str(raw, "kind", context=ctx)
        if "items" not in raw:
            raise ValueError(f"{ctx} 缺少必填字段: items")
        raw_items = _require_sequence(raw["items"], field=f"{ctx}.items")
        items: list[str] = []
        for idx, item in enumerate(raw_items):
            if not isinstance(item, str):
                raise ValueError(f"{ctx}.items[{idx}] 必须是字符串")
            items.append(item)
        return ResourceList(kind=kind, items=tuple(items))

    if block_type == "diff":
        _reject_unknown_keys(raw, frozenset({"type", "before", "after"}), context=ctx)
        return Diff(
            before=_require_str(raw, "before", context=ctx),
            after=_require_str(raw, "after", context=ctx),
        )

    if block_type == "dry_run":
        _reject_unknown_keys(raw, frozenset({"type", "ok", "output"}), context=ctx)
        if "ok" not in raw:
            raise ValueError(f"{ctx} 缺少必填字段: ok")
        return DryRunResult(
            ok=_require_bool(raw["ok"], field=f"{ctx}.ok"),
            output=_require_str(raw, "output", context=ctx),
        )

    if block_type == "risk":
        _reject_unknown_keys(raw, frozenset({"type", "risk", "message"}), context=ctx)
        if "risk" not in raw:
            raise ValueError(f"{ctx} 缺少必填字段: risk")
        return RiskNote(
            risk=_parse_risk(raw["risk"], field=f"{ctx}.risk"),
            message=_require_str(raw, "message", context=ctx),
        )

    if block_type == "link":
        _reject_unknown_keys(raw, frozenset({"type", "label", "url"}), context=ctx)
        return Link(
            label=_require_str(raw, "label", context=ctx),
            url=_require_str(raw, "url", context=ctx),
        )

    if block_type == "targets":
        _reject_unknown_keys(
            raw, frozenset({"type", "kind", "items", "total"}), context=ctx
        )
        kind = _require_str(raw, "kind", context=ctx)
        target_items: list[TargetRef] = []
        if "items" in raw and raw["items"] is not None:
            raw_items = _require_sequence(raw["items"], field=f"{ctx}.items")
            for idx, item in enumerate(raw_items):
                t_ctx = f"{ctx}.items[{idx}]"
                if not isinstance(item, Mapping):
                    raise ValueError(f"{t_ctx} 必须是对象")
                _reject_unknown_keys(
                    item,
                    frozenset({"id", "label", "status", "note"}),
                    context=t_ctx,
                )
                target_items.append(
                    TargetRef(
                        id=_require_str(item, "id", context=t_ctx),
                        label=_require_str(item, "label", context=t_ctx),
                        status=_optional_str(item, "status", "unknown", context=t_ctx),
                        note=_optional_str(item, "note", "", context=t_ctx),
                    )
                )
        total = _optional_int(raw, "total", len(target_items), context=ctx)
        assert total is not None
        if total < 0:
            raise ValueError(f"{ctx}.total 不能为负数")
        return TargetsBlock(kind=kind, items=tuple(target_items), total=total)

    if block_type == "files":
        _reject_unknown_keys(raw, frozenset({"type", "items"}), context=ctx)
        if "items" not in raw:
            raise ValueError(f"{ctx} 缺少必填字段: items")
        raw_items = _require_sequence(raw["items"], field=f"{ctx}.items")
        file_items: list[FileRef] = []
        for idx, item in enumerate(raw_items):
            f_ctx = f"{ctx}.items[{idx}]"
            if not isinstance(item, Mapping):
                raise ValueError(f"{f_ctx} 必须是对象")
            _reject_unknown_keys(
                item,
                frozenset({"name", "size", "dest_path", "overwrite", "sha256_short"}),
                context=f_ctx,
            )
            size = _optional_int(item, "size", 0, context=f_ctx)
            assert size is not None
            if size < 0:
                raise ValueError(f"{f_ctx}.size 不能为负数")
            file_items.append(
                FileRef(
                    name=_require_str(item, "name", context=f_ctx),
                    size=size,
                    dest_path=_optional_str(item, "dest_path", "", context=f_ctx),
                    overwrite=_optional_bool(item, "overwrite", False, context=f_ctx),
                    sha256_short=_optional_str(item, "sha256_short", "", context=f_ctx),
                )
            )
        return FilesBlock(items=tuple(file_items))

    if block_type == "plan":
        _reject_unknown_keys(raw, frozenset({"type", "steps", "strategy"}), context=ctx)
        if "steps" not in raw:
            raise ValueError(f"{ctx} 缺少必填字段: steps")
        raw_steps = _require_sequence(raw["steps"], field=f"{ctx}.steps")
        steps: list[PlanStep] = []
        for idx, item in enumerate(raw_steps):
            p_ctx = f"{ctx}.steps[{idx}]"
            if not isinstance(item, Mapping):
                raise ValueError(f"{p_ctx} 必须是对象")
            _reject_unknown_keys(
                item,
                frozenset({"label", "detail", "at", "batch"}),
                context=p_ctx,
            )
            at_val: str | None = None
            if "at" in item and item["at"] is not None:
                if not isinstance(item["at"], str):
                    raise ValueError(f"{p_ctx}.at 必须是字符串或 null")
                at_val = item["at"]
            steps.append(
                PlanStep(
                    label=_require_str(item, "label", context=p_ctx),
                    detail=_optional_str(item, "detail", "", context=p_ctx),
                    at=at_val,
                    batch=_optional_int(item, "batch", None, context=p_ctx),
                )
            )
        return PlanBlock(
            steps=tuple(steps),
            strategy=_optional_str(raw, "strategy", "", context=ctx),
        )

    if block_type == "impact":
        _reject_unknown_keys(
            raw,
            frozenset({"type", "reversible", "undo_window_s", "factors"}),
            context=ctx,
        )
        reversible = _optional_bool(raw, "reversible", False, context=ctx)
        undo_window_s = _optional_int(raw, "undo_window_s", None, context=ctx)
        if undo_window_s is not None and undo_window_s < 0:
            raise ValueError(f"{ctx}.undo_window_s 不能为负数")
        factors: list[ImpactFactor] = []
        if "factors" in raw and raw["factors"] is not None:
            raw_factors = _require_sequence(raw["factors"], field=f"{ctx}.factors")
            for idx, item in enumerate(raw_factors):
                i_ctx = f"{ctx}.factors[{idx}]"
                if not isinstance(item, Mapping):
                    raise ValueError(f"{i_ctx} 必须是对象")
                _reject_unknown_keys(
                    item,
                    frozenset({"label_key", "risk", "detail"}),
                    context=i_ctx,
                )
                if "risk" not in item:
                    raise ValueError(f"{i_ctx} 缺少必填字段: risk")
                factors.append(
                    ImpactFactor(
                        label_key=_require_str(item, "label_key", context=i_ctx),
                        risk=_parse_risk(item["risk"], field=f"{i_ctx}.risk"),
                        detail=_optional_str(item, "detail", "", context=i_ctx),
                    )
                )
        return ImpactBlock(
            reversible=reversible,
            undo_window_s=undo_window_s,
            factors=tuple(factors),
        )

    # tool_args
    _reject_unknown_keys(
        raw,
        frozenset({"type", "tool_name", "tool_title", "args", "rationale"}),
        context=ctx,
    )
    tool_name = _require_str(raw, "tool_name", context=ctx)
    tool_title = _optional_str(raw, "tool_title", "", context=ctx)
    rationale = _optional_str(raw, "rationale", "", context=ctx)
    args: list[ToolArgItem] = []
    if "args" in raw and raw["args"] is not None:
        raw_args = _require_sequence(raw["args"], field=f"{ctx}.args")
        for idx, item in enumerate(raw_args):
            a_ctx = f"{ctx}.args[{idx}]"
            if not isinstance(item, Mapping):
                raise ValueError(f"{a_ctx} 必须是对象")
            _reject_unknown_keys(
                item,
                frozenset({"key", "value", "redacted"}),
                context=a_ctx,
            )
            args.append(
                ToolArgItem(
                    key=_require_str(item, "key", context=a_ctx),
                    value=_require_str(item, "value", context=a_ctx),
                    redacted=_optional_bool(item, "redacted", False, context=a_ctx),
                )
            )
    return ToolArgsBlock(
        tool_name=tool_name,
        tool_title=tool_title,
        args=tuple(args),
        rationale=rationale,
    )


def parse_plugin_preview(raw: Mapping[str, object]) -> PreviewBundle:
    """严格解析插件返回的 preview 字典并执行脱敏与裁剪。"""
    if not isinstance(raw, Mapping):
        raise ValueError("插件 preview 必须是字典")
    _reject_unknown_keys(
        raw, frozenset({"version", "headline", "blocks"}), context="preview"
    )
    version = 2
    if "version" in raw and raw["version"] is not None:
        version = _require_int(raw["version"], field="preview.version")
        if version not in (1, 2):
            raise ValueError(f"preview.version 不支持: {version!r}")
    headline = _parse_headline(raw.get("headline"))
    if "blocks" not in raw:
        raise ValueError("preview 缺少必填字段: blocks")
    raw_blocks = _require_sequence(raw["blocks"], field="preview.blocks")
    blocks = tuple(_parse_block(item, idx) for idx, item in enumerate(raw_blocks))
    bundle = PreviewBundle(version=version, headline=headline, blocks=blocks)
    sanitized = sanitize_preview_bundle(bundle)
    assert sanitized is not None
    return sanitized
