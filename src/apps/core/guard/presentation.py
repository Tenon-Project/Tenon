"""Guard 展示数据序列化。"""
from __future__ import annotations

from collections.abc import Mapping

from src.apps.core.guard.contracts import (
    CodeBlock,
    Diff,
    DryRunResult,
    GuardKindSpec,
    GuardReceipt,
    KeyValues,
    Link,
    PreflightResult,
    PreviewBundle,
    ResourceList,
    RiskNote,
    Summary,
)


def preview_to_dict(bundle: PreviewBundle | None) -> dict[str, object]:
    """把预览区块序列化为可存 JSON 的结构。"""
    if bundle is None:
        return {"blocks": []}
    blocks: list[dict[str, object]] = []
    for block in bundle.blocks:
        if isinstance(block, Summary):
            blocks.append({"type": "summary", "text": block.text})
        elif isinstance(block, KeyValues):
            blocks.append(
                {
                    "type": "key_values",
                    "items": [[key, value] for key, value in block.items],
                }
            )
        elif isinstance(block, CodeBlock):
            blocks.append(
                {"type": "code", "code": block.code, "language": block.language}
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
    return {"blocks": blocks}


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


def preflight_to_dict(result: PreflightResult) -> dict[str, object]:
    """把预检结果序列化为 API 响应结构。"""
    return {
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
        "step_up_required": result.step_up_required,
        "cooldown_seconds": result.cooldown_seconds,
        "challenge_id": result.challenge_id,
        "payload_hash": result.payload_hash,
        "grant_hit": result.grant_hit,
        "degraded_from": result.degraded_from.value if result.degraded_from else None,
        "preview": preview_to_dict(result.preview),
        "receipt": receipt_to_dict(result.receipt),
    }


def confirmation_phrase(kind: GuardKindSpec, payload: Mapping[str, object]) -> str:
    """返回输入确认词要求的文本。"""
    for field in ("resource_name", "name", "group_name", "node_name"):
        value = payload.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    short_name = kind.id.rsplit(".", 1)[-1].rsplit("/", 1)[-1]
    return short_name
