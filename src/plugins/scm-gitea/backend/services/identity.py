from __future__ import annotations

import secrets
from collections.abc import Callable

from ..serializers import stable_project_organization, stable_user_email, stable_user_name


class IdentityService:
    def __init__(self, *, client, store, password_factory: Callable[[], str] | None = None):
        self._client = client
        self._store = store
        self._password_factory = password_factory or (lambda: secrets.token_urlsafe(32))

    def ensure_user(self, *, user_id: object, email: object, display_name: object) -> dict:
        username = stable_user_name(user_id)
        existing = self._store.get_user_mapping(int(user_id))
        if existing:
            return dict(existing)

        normalized_email = stable_user_email(user_id, email)
        normalized_display_name = _display_name(display_name)
        remote = self._client.get_optional(f"/users/{username}")
        if remote is None:
            password = str(self._password_factory() or "")
            if len(password) < 16:
                raise ValueError("bootstrap password must contain at least 16 characters")
            remote = self._client.request(
                "POST",
                "/admin/users",
                json={
                    "username": username,
                    "full_name": normalized_display_name,
                    "email": normalized_email,
                    "password": password,
                    "must_change_password": False,
                    "send_notify": False,
                    "restricted": True,
                    "visibility": "private",
                },
            )
        remote_id = _positive_id(remote, "Gitea user")
        remote_username = str((remote or {}).get("login") or (remote or {}).get("username") or "")
        if remote_username != username:
            raise ValueError("Gitea user response does not match stable username")
        return self._store.save_user_mapping({
            "user_id": int(user_id),
            "gitea_user_id": remote_id,
            "username": username,
            "display_name": normalized_display_name,
            "email": _native_email(remote),
            "state": "active",
        })

    def git_author_identity(self, user_id: int) -> dict[str, str]:
        """Read the configured identity from the exact mapped native account."""
        username = stable_user_name(user_id)
        mapping = self._store.get_user_mapping(user_id)
        if (not isinstance(mapping, dict) or mapping.get("user_id") != user_id
                or mapping.get("username") != username or mapping.get("state") != "active"
                or type(mapping.get("gitea_user_id")) is not int or mapping["gitea_user_id"] <= 0):
            raise PermissionError("Native Git user mapping is unavailable")
        remote = self._client.request("GET", f"/users/{username}")
        if (not isinstance(remote, dict) or remote.get("login") != username
                or type(remote.get("id")) is not int or remote["id"] != mapping["gitea_user_id"]
                or remote.get("is_admin") is True or remote.get("active") is not True):
            raise PermissionError("Native Git user identity differs")
        email = _native_email(remote)
        if not email:
            raise PermissionError("Native Git user email is unavailable")
        return {"name": username, "email": email}

    def ensure_organization(
        self,
        *,
        project_id: object,
        display_name: object,
        owner_plugin_id: str = "",
    ) -> dict:
        organization = stable_project_organization(project_id)
        existing = self._store.get_object_mapping("organization", str(project_id))
        if existing:
            if owner_plugin_id and str(existing.get("owner_plugin_id") or "") != owner_plugin_id:
                raise PermissionError("organization mapping belongs to another caller")
            return dict(existing)
        normalized_display_name = _display_name(display_name)
        remote = self._client.get_optional(f"/orgs/{organization}")
        if remote is None:
            remote = self._client.request(
                "POST",
                "/orgs",
                json={
                    "username": organization,
                    "full_name": normalized_display_name,
                    "visibility": "private",
                    "repo_admin_change_team_access": False,
                },
            )
        remote_id = _positive_id(remote, "Gitea organization")
        remote_name = str((remote or {}).get("name") or (remote or {}).get("username") or "")
        if remote_name != organization:
            raise ValueError("Gitea organization response does not match stable name")
        return self._store.save_object_mapping({
            "owner_plugin_id": str(owner_plugin_id),
            "object_type": "organization",
            "local_object_id": str(project_id),
            "gitea_object_id": remote_id,
            "gitea_owner": organization,
            "gitea_name": organization,
            "version": 1,
            "metadata_json": {"display_name": normalized_display_name},
        })


def _native_email(remote: object) -> str:
    if not isinstance(remote, dict) or not isinstance(remote.get("email"), str):
        return ""
    email = remote["email"].strip()
    if not email or email.count("@") != 1 or len(email) > 254 or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in email):
        return ""
    local, domain = email.split("@")
    return email if local and domain else ""


def _positive_id(payload: object, label: str) -> int:
    if not isinstance(payload, dict) or isinstance(payload.get("id"), bool):
        raise ValueError(f"{label} response id is invalid")
    try:
        value = int(payload["id"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{label} response id is invalid") from exc
    if value <= 0:
        raise ValueError(f"{label} response id is invalid")
    return value


def _display_name(value: object) -> str:
    text = str(value or "").strip()
    if not text or len(text) > 100:
        raise ValueError("display_name is invalid")
    return text


__all__ = ["IdentityService"]
