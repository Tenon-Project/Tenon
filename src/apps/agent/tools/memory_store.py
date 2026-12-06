"""用户级记忆的数据访问。

设计对齐成熟 Agent 的记忆模式：
- **按事实分条**（user/feedback/project/reference 四类），检索时按相关性
  挑条注入，不全量倾倒
- **同一 user + name 唯一**，覆盖式更新——修正记忆走「更新原条」而不是
  追加「之前那条作废了」
- **按用户隔离**：记忆是"这个用户怎么工作、环境长什么样"，跨用户共享
  等于把 A 的偏好强加给 B
"""
from __future__ import annotations

import re

from django.db import transaction

from src.apps.agent.models import AgentMemory, MemoryType


#: 记忆标识的形态约束（kebab-case slug）。
_NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{1,78}$")

#: 单条记忆内容上限（字符）。记忆是事实不是文档，超长说明该拆条。
MAX_CONTENT_CHARS = 8000


def normalize_name(value: str) -> str:
    """把任意输入归一成合法的记忆标识。

    中文等非 slug 字符按词转短横线不可行（无分词依赖），这里退而求其次：
    非法字符替换为短横线、折叠连续横线、小写化。归一后仍不合法（全中文且
    无分隔）时返回空串，调用方拒绝。

    Parameters
    ----------
    value:
        原始标识。

    Returns
    -------
    str
        归一后的 slug；无法归一时为空串。
    """
    lowered = str(value or "").strip().lower()
    replaced = re.sub(r"[^a-z0-9]+", "-", lowered).strip("-")
    collapsed = re.sub(r"-{2,}", "-", replaced)
    if not _NAME_PATTERN.fullmatch(collapsed):
        return ""
    return collapsed


def save_memory(
    user,
    *,
    memory_type: str,
    name: str,
    content: str,
    description: str = "",
) -> tuple[AgentMemory, bool]:
    """保存（新建或覆盖）一条记忆。

    Parameters
    ----------
    user:
        归属用户。
    memory_type:
        四类之一（见 `MemoryType`）。
    name:
        记忆标识；会归一成 slug。
    content:
        记忆内容。
    description:
        一句话摘要，供检索时快速判断相关性。

    Returns
    -------
    tuple[AgentMemory, bool]
        记忆与是否新建。

    Raises
    ------
    ValueError
        类型未知、标识无法归一或内容为空/超长时抛出。
    """
    if memory_type not in MemoryType.ALL:
        raise ValueError(
            f"未知记忆类型 {memory_type!r}，可选：{', '.join(sorted(MemoryType.ALL))}"
        )
    slug = normalize_name(name)
    if not slug:
        raise ValueError(
            f"记忆标识无法归一为 slug（小写字母/数字/短横线）: {name!r}"
        )
    text = str(content or "").strip()
    if not text:
        raise ValueError("记忆内容不能为空")
    if len(text) > MAX_CONTENT_CHARS:
        raise ValueError(f"记忆内容过长（{len(text)} > {MAX_CONTENT_CHARS} 字符），请拆成多条")

    with transaction.atomic():
        record, created = AgentMemory.objects.update_or_create(
            user=user,
            name=slug,
            defaults={
                "memory_type": memory_type,
                "content": text,
                "description": str(description or "").strip()[:300],
            },
        )
    return record, created


def recall_memories(
    user,
    *,
    memory_type: str = "",
    query: str = "",
    limit: int = 20,
) -> list[AgentMemory]:
    """检索记忆。

    检索是子串匹配而不是向量检索：记忆条目带精准的 name/description，
    模型用它挑条足够；引入向量库会多一个运维组件而收益存疑。

    Parameters
    ----------
    user:
        归属用户。
    memory_type:
        类型过滤；空表示不限。
    query:
        关键词（匹配 name/description/content）；空表示全部。
    limit:
        条数上限。

    Returns
    -------
    list[AgentMemory]
        按更新时间倒序。
    """
    from django.db.models import Q

    if memory_type and memory_type not in MemoryType.ALL:
        raise ValueError(
            f"未知记忆类型 {memory_type!r}，可选：{', '.join(sorted(MemoryType.ALL))}"
        )
    query_set = AgentMemory.objects.filter(user=user)
    if memory_type:
        query_set = query_set.filter(memory_type=memory_type)
    needle = str(query or "").strip()
    if needle:
        query_set = query_set.filter(
            Q(name__icontains=needle)
            | Q(description__icontains=needle)
            | Q(content__icontains=needle)
        )
    return list(query_set.order_by("-updated_at", "-id")[:max(1, min(limit, 100))])


def forget_memory(user, *, name: str) -> bool:
    """按标识删除记忆。

    Parameters
    ----------
    user:
        归属用户。
    name:
        记忆标识（会归一）。

    Returns
    -------
    bool
        是否删除；不存在返回 False（幂等）。
    """
    slug = normalize_name(name)
    if not slug:
        return False
    deleted, _detail = AgentMemory.objects.filter(user=user, name=slug).delete()
    return bool(deleted)


__all__ = [
    "MAX_CONTENT_CHARS",
    "forget_memory",
    "normalize_name",
    "recall_memories",
    "save_memory",
]