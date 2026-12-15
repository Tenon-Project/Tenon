"""Guard 展示数据序列化。"""
from __future__ import annotations

from collections.abc import Mapping

from src.apps.core.guard.contracts import (
    CodeBlock,
    Diff,
    DryRunResult,
    FilesBlock,
    GuardKindSpec,
    GuardReceipt,
    Headline,
    ImpactBlock,
    KeyValues,
    Link,
    PlanBlock,
    PreflightResult,
    PreviewBundle,
    ResourceList,
    Risk,
    RiskNote,
    Summary,
    TargetsBlock,
    ToolArgsBlock,
)


def preview_to_dict(bundle: PreviewBundle | None) -> dict[str, object]:
    """把预览区块序列化为可存 JSON 的结构。"""
    if bundle is None:
        return {"version": 2, "headline": None, "blocks": []}
    headline_dict: dict[str, object] | None = None
    if bundle.headline is not None:
        headline_dict = {
            "action": bundle.headline.action,
            "object_kind": bundle.headline.object_kind,
            "count": bundle.headline.count,
            "object_label": bundle.headline.object_label,
        }
    blocks: list[dict[str, object]] = []
    for block in bundle.blocks:
        if isinstance(block, Summary):
            blocks.append({"type": "summary", "text": block.text})
        elif isinstance(block, KeyValues):
            blocks.append(
                {
                    "type": "key_values",
                    "items": [[key, value] for key, value in block.items],
                    "redacted_keys": list(block.redacted_keys),
                }
            )
        elif isinstance(block, CodeBlock):
            blocks.append(
                {
                    "type": "code",
                    "code": block.code,
                    "language": block.language,
                    "danger_spans": [
                        {
                            "start": span.start,
                            "end": span.end,
                            "reason": span.reason,
                        }
                        for span in block.danger_spans
                    ],
                }
            )
        elif isinstance(block, ResourceList):
            blocks.append(
                {"type": "resources", "kind": block.kind, "items": list(block.items)}
            )
        elif isinstance(block, Diff):
            blocks.append({"type": "diff", "before": block.before, "after": block.after})
        elif isinstance(block, DryRunResult):
            blocks.append({"type": "dry_run", "ok": block.ok, "output": block.output})
        elif isinstance(block, RiskNote):
            blocks.append(
                {"type": "risk", "risk": int(block.risk), "message": block.message}
            )
        elif isinstance(block, Link):
            blocks.append({"type": "link", "label": block.label, "url": block.url})
        elif isinstance(block, TargetsBlock):
            blocks.append(
                {
                    "type": "targets",
                    "kind": block.kind,
                    "total": block.total,
                    "items": [
                        {
                            "id": item.id,
                            "label": item.label,
                            "status": item.status,
                            "note": item.note,
                        }
                        for item in block.items
                    ],
                }
            )
        elif isinstance(block, FilesBlock):
            blocks.append(
                {
                    "type": "files",
                    "items": [
                        {
                            "name": item.name,
                            "size": item.size,
                            "dest_path": item.dest_path,
                            "overwrite": item.overwrite,
                            "sha256_short": item.sha256_short,
                        }
                        for item in block.items
                    ],
                }
            )
        elif isinstance(block, PlanBlock):
            blocks.append(
                {
                    "type": "plan",
                    "strategy": block.strategy,
                    "steps": [
                        {
                            "label": step.label,
                            "detail": step.detail,
                            "at": step.at,
                            "batch": step.batch,
                        }
                        for step in block.steps
                    ],
                }
            )
        elif isinstance(block, ImpactBlock):
            blocks.append(
                {
                    "type": "impact",
                    "reversible": block.reversible,
                    "undo_window_s": block.undo_window_s,
                    "factors": [
                        {
                            "label_key": factor.label_key,
                            "risk": int(factor.risk),
                            "detail": factor.detail,
                        }
                        for factor in block.factors
                    ],
                }
            )
        elif isinstance(block, ToolArgsBlock):
            blocks.append(
                {
                    "type": "tool_args",
                    "tool_name": block.tool_name,
                    "tool_title": block.tool_title,
                    "rationale": block.rationale,
                    "args": [
                        {
                            "key": arg.key,
                            "value": arg.value,
                            "redacted": arg.redacted,
                        }
                        for arg in block.args
                    ],
                }
            )
    return {
        "version": bundle.version,
        "headline": headline_dict,
        "blocks": blocks,
    }


def receipt_to_dict(receipt: GuardReceipt | None) -> dict[str, object] | None:
    """把回执序列化为 API 响应结构。"""
    if receipt is None:
        return None
    return {
        "guard_id": receipt.guard_id,
        "kind_id": receipt.kind_id,
        "payload_hash": receipt.payload_hash,
        "revision": receipt.revision,
        "actor_user_id": receipt.actor_user_id,
        "issued_at": receipt.issued_at.isoformat(),
        "expires_at": receipt.expires_at.isoformat() if receipt.expires_at else None,
        "token": receipt.token,
    }


def plugin_card_ui_for_kind(kind: GuardKindSpec | None) -> dict[str, str] | None:
    """当类型属于插件且声明了自定义卡片组件时，返回前端挂载元数据。"""
    if kind is None:
        return None
    if kind.id.startswith("plugin:") and str(kind.ui_component or "").strip():
        return {"plugin_id": kind.owner, "kind_id": kind.id}
    return None


def preflight_to_dict(result: PreflightResult) -> dict[str, object]:
    """把预检结果序列化为 API 响应结构。"""
    return {
        "kind_id": result.kind_id,
        "outcome": result.outcome.value,
        "risk": int(result.risk),
        "risk_explanations": [
            {
                "assessor_id": item.assessor_id,
                "risk": int(item.risk),
                "explanation": item.explanation,
                "categories": list(item.categories),
            }
            for item in result.risk_explanations
        ],
        "confirm_strength": (
            result.confirm_strength.value if result.confirm_strength is not None else None
        ),
        "confirm_phrase": result.confirm_phrase,
        "step_up_required": result.step_up_required,
        "cooldown_seconds": result.cooldown_seconds,
        "challenge_id": result.challenge_id,
        "payload_hash": result.payload_hash,
        "grant_hit": result.grant_hit,
        "grantable": dict(result.grantable) if result.grantable else None,
        "degraded_from": result.degraded_from.value if result.degraded_from else None,
        "preview": preview_to_dict(result.preview),
        "receipt": receipt_to_dict(result.receipt),
        "plugin_card_ui": dict(result.plugin_card_ui) if result.plugin_card_ui else None,
    }


def confirmation_phrase(kind: GuardKindSpec, payload: Mapping[str, object]) -> str:
    """返回输入确认词要求的文本。"""
    for field in ("resource_name", "name", "group_name", "node_name"):
        value = payload.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    context = payload.get("context")
    if isinstance(context, Mapping):
        value = context.get("resource_name")
        if isinstance(value, str) and value.strip():
            return value.strip()
    short_name = kind.id.rsplit(".", 1)[-1].rsplit("/", 1)[-1]
    return short_name


def render_headline_text(
    kind_id: str,
    bundle: PreviewBundle | None,
    fallback_summary: str = "",
) -> str:
    """把 PreviewBundle.headline 渲染为用于通知、邮件与 IM 的场景化中文标题。"""
    if bundle is None or bundle.headline is None:
        return str(fallback_summary or "")
    headline = bundle.headline
    action = str(headline.action or "").strip()
    label = str(headline.object_label or "").strip()
    count = headline.count

    if action == "execute":
        if label and count is not None:
            return f"在集群 {label} 执行命令（{count} 台节点）"
        if label:
            return f"在集群 {label} 执行命令"
        if count is not None:
            return f"在 {count} 台节点执行命令"
        return "执行集群命令"

    if action == "deploy":
        if label and count is not None:
            return f"向 {label} 分发 {count} 个文件"
        if count is not None:
            return f"分发 {count} 个文件"
        if label:
            return f"向 {label} 分发文件"
        return "集群文件分发"

    if action == "call_tool":
        return f"Agent 调用工具 {label}" if label else "Agent 工具调用"

    if action == "run_playbook":
        if label and count is not None:
            return f"运行 Playbook「{label}」（{count} 台节点）"
        if label:
            return f"运行 Playbook「{label}」"
        if count is not None:
            return f"运行 Playbook（{count} 台节点）"
        return "运行 Playbook"

    if action == "remediate_drift":
        if label and count is not None:
            return f"修复集群 {label} 的 {count} 处配置漂移"
        if count is not None:
            return f"修复 {count} 处配置漂移"
        if label:
            return f"集群 {label} 配置漂移修复"
        return "配置漂移修复"

    if action == "schedule_task":
        if label and count is not None:
            return f"下发定时任务「{label}」（{count} 台节点）"
        if label:
            return f"下发定时任务「{label}」"
        if count is not None:
            return f"下发定时任务（{count} 台节点）"
        return "下发集群定时任务"

    if action == "federation_execute":
        if label and count is not None:
            return f"联邦「{label}」跨 {count} 个集群执行命令"
        if count is not None:
            return f"跨 {count} 个集群联邦执行命令"
        if label:
            return f"联邦「{label}」执行命令"
        return "集群联邦命令执行"

    if action == "cluster_maintenance":
        if label and count is not None:
            return f"集群滚动维护（{label}，{count} 台节点）"
        if count is not None:
            return f"集群滚动维护（{count} 台节点）"
        if label:
            return f"集群滚动维护（{label}）"
        return "集群滚动维护"

    if action == "enter_maintenance":
        return f"节点 {label} 进入维护模式" if label else "节点进入维护模式"

    if action == "maintenance_window":
        return f"节点 {label} 执行系统维护" if label else "节点系统维护"

    if action == "maintenance_apply":
        return f"节点 {label} 执行维护清理" if label else "节点维护清理"

    if action == "storage_operate":
        return f"节点存储操作：{label}" if label else "节点存储操作"

    if action == "system_manage":
        return f"节点 {label} 系统管理" if label else "节点系统管理"

    if action == "force_release":
        if count is not None and count > 0:
            if label:
                return f"强制释放主机 {label}（{count} 个租约）"
            return f"强制释放 Runtime Host（{count} 个租约）"
        if label:
            return f"强制释放主机 {label}"
        return "强制释放 Runtime Host"

    if action == "undo":
        return f"撤销操作：{label}" if label else "撤销已执行操作"

    if action == "delegate_plugin":
        return f"插件委托执行：{label}" if label else "插件委托执行"

    if action:
        if label and count is not None:
            return f"{action} {label}（{count}）"
        if label:
            return f"{action} {label}"
        if count is not None:
            return f"{action}（{count}）"
        return action
    return str(fallback_summary or kind_id)


def render_headline_for_kind(
    kind_id: str,
    payload: Mapping[str, object] | None,
    risk: Risk,
    fallback_summary: str = "",
    *,
    registry=None,
) -> str:
    """安全调用类型 preview 并渲染场景化中文标题，异常时回退到摘要文本。"""
    try:
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle
        from src.apps.core.guard.registry import default_guard_registry

        active_registry = registry or default_guard_registry()
        kind = active_registry.get_kind(kind_id)
        handlers = active_registry.handlers_for(kind)
        bundle = handlers.preview(payload if isinstance(payload, Mapping) else {}, risk)
        if isinstance(bundle, PreviewBundle):
            sanitized = sanitize_preview_bundle(bundle)
            return render_headline_text(
                kind_id,
                sanitized if sanitized is not None else bundle,
                fallback_summary=fallback_summary,
            )
    except Exception:
        pass
    return str(fallback_summary or "")
