"""scm-gitea 输入序列化与规范化校验器。

将 Panel 侧的用户 ID、项目 ID 与仓库 slug 等原始输入，
转换为 Gitea 侧可接受的稳定标识（用户名、组织名、邮箱、仓库路径）。
"""

from __future__ import annotations

import re
import uuid


GITEA_OWNER_MAX_LENGTH = 40
REPOSITORY_MAX_LENGTH = 100
_DIGITS = re.compile(r"^[0-9]+$")
_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


def stable_user_name(user_id: object) -> str:
    """根据 Panel 用户 ID 生成确定性的 Gitea 用户名。

    Args:
        user_id: Panel 用户主键，必须为正整数字符串或整数。

    Returns:
        形如 ``sm-u-<id>`` 的稳定 Gitea 用户名。

    Raises:
        ValueError: user_id 不是正整数，或生成的用户名超过 40 字符。
    """
    if isinstance(user_id, bool):
        raise ValueError("user_id must be a positive integer")
    raw = str(user_id or "")
    if not _DIGITS.fullmatch(raw) or int(raw) <= 0:
        raise ValueError("user_id must be a positive integer")
    value = f"sm-u-{raw}"
    if len(value) > GITEA_OWNER_MAX_LENGTH:
        raise ValueError("Gitea username exceeds 40 characters")
    return value


def stable_user_email(user_id: object, email: object) -> str:
    """返回 Gitea 可用的邮箱地址，不要求 Panel 用户必须配置邮箱。

    Args:
        user_id: Panel 用户主键，用于推导占位邮箱的用户名前缀。
        email: 用户提供的邮箱，可为空。

    Returns:
        合法邮箱原样返回；邮箱为空时返回 ``<用户名>@users.invalid``
        占位地址。

    Raises:
        ValueError: 邮箱格式非法（超长、多个 @ 或包含空白字符）。
    """
    username = stable_user_name(user_id)
    value = str(email or "").strip()
    if not value:
        return f"{username}@users.invalid"
    if len(value) > 254 or value.count("@") != 1 or any(char.isspace() for char in value):
        raise ValueError("email is invalid")
    return value


def stable_project_organization(project_id: object) -> str:
    """根据项目 UUID 生成确定性的 Gitea 组织名。

    Args:
        project_id: 项目 UUID，可为字符串或 UUID 对象。

    Returns:
        形如 ``sm-p-<hex>`` 的稳定 Gitea 组织名。

    Raises:
        ValueError: project_id 不是合法 UUID，或生成的组织名超过 40 字符。
    """
    try:
        parsed = uuid.UUID(str(project_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("project_id must be a UUID") from exc
    value = f"sm-p-{parsed.hex}"
    if len(value) > GITEA_OWNER_MAX_LENGTH:
        raise ValueError("Gitea organization exceeds 40 characters")
    return value


def repository_slug(value: object) -> str:
    """校验并规范化仓库 slug（仓库路径名）。

    Args:
        value: 待校验的仓库 slug 原始值。

    Returns:
        通过校验的仓库 slug。

    Raises:
        ValueError: slug 含首尾空白、不符合命名规则、为 ``.``/``..``
        或长度超过上限。
    """
    raw = str(value or "")
    if raw != raw.strip() or not _REPOSITORY.fullmatch(raw):
        raise ValueError("repository slug is invalid")
    if raw in {".", ".."} or len(raw) > REPOSITORY_MAX_LENGTH:
        raise ValueError("repository slug is invalid")
    return raw


__all__ = [
    "GITEA_OWNER_MAX_LENGTH",
    "REPOSITORY_MAX_LENGTH",
    "repository_slug",
    "stable_user_email",
    "stable_project_organization",
    "stable_user_name",
]
