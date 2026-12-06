from __future__ import annotations

import re
import uuid


GITEA_OWNER_MAX_LENGTH = 40
REPOSITORY_MAX_LENGTH = 100
_DIGITS = re.compile(r"^[0-9]+$")
_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


def stable_user_name(user_id: object) -> str:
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
    """Return a Gitea-safe address without requiring Panel users to have mail."""
    username = stable_user_name(user_id)
    value = str(email or "").strip()
    if not value:
        return f"{username}@users.invalid"
    if len(value) > 254 or value.count("@") != 1 or any(char.isspace() for char in value):
        raise ValueError("email is invalid")
    return value


def stable_project_organization(project_id: object) -> str:
    try:
        parsed = uuid.UUID(str(project_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("project_id must be a UUID") from exc
    value = f"sm-p-{parsed.hex}"
    if len(value) > GITEA_OWNER_MAX_LENGTH:
        raise ValueError("Gitea organization exceeds 40 characters")
    return value


def repository_slug(value: object) -> str:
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
