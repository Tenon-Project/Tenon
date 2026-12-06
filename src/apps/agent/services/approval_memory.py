"""会话级审批记忆："本会话内这个操作不再问"。

语义：用户在审批卡上选择"本会话内允许"后，**同一会话**里对**同一工具 +
同一参数**的后续调用不再弹审批框，直接执行。

为什么按 (工具, 参数) 记账而不是按工具：按工具会让"允许重启 A 节点"变成
"允许重启任意节点"，一次确认被放大成整类操作的通行证。把参数纳入键位后，
授权范围就是用户实际看到并同意的那一次调用。

为什么只按会话：会话是用户心理上的工作单元（"我正在排查这次故障"）。
跨会话记忆等于长期授权，用户不会再看到确认框，而审批的意义正在于
"每次都让人看一眼"。

安全边界：
- **系统级（SYSTEM 风险）操作不适用**：必须审批 + 二次验证，不接受
  会话记忆。这是刻意的——系统级操作影响面最大，豁免它的风险高于
  带来的便利。
- 缓存**丢失即重新询问**（fail-closed），因此它是可用性优化而非安全
  依赖项。
- 用户可以在会话内撤销：撤销后所有记忆条目清空，后续调用重新询问。
"""
from __future__ import annotations

import hashlib
import json

from django.core.cache import cache

from src.util.cache_keys import (
    CACHE_PREFIX_AGENT_APPROVAL_MEMORY,
    CACHE_TTL_AGENT_APPROVAL_MEMORY,
)
from src.util.logger import Log


def _session_key(session_id) -> str:
    """会话级记忆的缓存键。

    Parameters
    ----------
    session_id:
        会话主键。

    Returns
    -------
    str
        缓存键。
    """
    return f"{CACHE_PREFIX_AGENT_APPROVAL_MEMORY}{int(session_id)}"


def arguments_digest(args: dict | None) -> str:
    """把参数压成稳定摘要。

    `sort_keys=True` 保证键序不同的同一组参数得到同一摘要——LLM 每次
    生成的参数键序可能不同，按原样比对会让记忆永远不命中。摘要而不是
    原文入库：记忆键会进缓存，不值得把可能含敏感值的参数写进去。

    Parameters
    ----------
    args:
        工具参数。

    Returns
    -------
    str
        16 位十六进制摘要。
    """
    payload = json.dumps(dict(args or {}), ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def memory_entry(tool_name: str, args: dict | None) -> str:
    """构造一条记忆条目的标识。

    Parameters
    ----------
    tool_name:
        工具名。
    args:
        本次参数。

    Returns
    -------
    str
        `工具名:参数摘要`。
    """
    return f"{str(tool_name)}:{arguments_digest(args)}"


def _load(session_id) -> list[str]:
    """读取该会话已记住的条目。

    Parameters
    ----------
    session_id:
        会话主键。

    Returns
    -------
    list[str]
        条目列表；缓存不可用时返回空列表（fail-closed：按没记住处理，
        用户会被再问一次）。
    """
    try:
        value = cache.get(_session_key(session_id))
    except Exception as error:  # noqa: BLE001 - 读不到按未记忆处理
        Log.warning(f"[Agent] 读取审批记忆失败 session={session_id}: {error}")
        return []
    return [str(item) for item in value] if isinstance(value, list) else []


def is_remembered(session_id, tool_name: str, args: dict | None) -> bool:
    """该调用是否已在会话记忆里。

    Parameters
    ----------
    session_id:
        会话主键。
    tool_name:
        工具名。
    args:
        本次参数。

    Returns
    -------
    bool
        已记住返回 True。
    """
    entry = memory_entry(tool_name, args)
    return entry in _load(session_id)


def remember(session_id, tool_name: str, args: dict | None) -> None:
    """把一次批准登记为会话记忆。

    用读-改-写而不是把整表重写：缓存值是有界列表，条目数受会话内不同
    调用的数量限制。写入失败只告警——记不住最多让用户多点一次确认。

    Parameters
    ----------
    session_id:
        会话主键。
    tool_name:
        工具名。
    args:
        本次参数。
    """
    entry = memory_entry(tool_name, args)
    try:
        entries = _load(session_id)
        if entry not in entries:
            entries.append(entry)
        # 有界保留：会话内不同调用的条目数有限，但异常会话可能刷出很多
        # 变体（例如每次不同的检索词），加个上限避免缓存值无限增长。
        if len(entries) > 200:
            entries = entries[-200:]
        cache.set(
            _session_key(session_id), entries,
            timeout=CACHE_TTL_AGENT_APPROVAL_MEMORY,
        )
        Log.debug(f"[Agent] 已登记会话审批记忆 session={session_id} entry={entry}")
    except Exception as error:  # noqa: BLE001 - 记忆失败不能阻断审批本身
        Log.warning(f"[Agent] 写入审批记忆失败 session={session_id}: {error}")


def revoke(session_id) -> None:
    """清空该会话的全部记忆（用户主动撤销）。

    Parameters
    ----------
    session_id:
        会话主键。
    """
    try:
        cache.delete(_session_key(session_id))
    except Exception as error:  # noqa: BLE001 - 撤销失败不能阻断调用方
        Log.warning(f"[Agent] 清空审批记忆失败 session={session_id}: {error}")


def list_entries(session_id) -> list[str]:
    """列出该会话已记住的条目（供前端展示"本会话已允许的操作"）。

    Parameters
    ----------
    session_id:
        会话主键。

    Returns
    -------
    list[str]
        条目列表。
    """
    return _load(session_id)


__all__ = [
    "arguments_digest",
    "is_remembered",
    "list_entries",
    "memory_entry",
    "remember",
    "revoke",
]
