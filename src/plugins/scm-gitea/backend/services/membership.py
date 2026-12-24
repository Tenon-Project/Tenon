from __future__ import annotations

import re

from ..client import GiteaApiError


TEAM_DEFINITIONS = {
    "read": ("sm-read", "read"),
    "write": ("sm-write", "write"),
    "admin": ("sm-admin", "admin"),
}
_TEAM_REPOSITORY_UNITS = (
    "repo.actions",
    "repo.code",
    "repo.issues",
    "repo.packages",
    "repo.projects",
    "repo.pulls",
    "repo.releases",
    "repo.wiki",
)
_STABLE_USERNAME = re.compile(r"^sm-u-[1-9][0-9]{0,34}$")


class TeamService:
    def __init__(self, *, client, store):
        self._client = client
        self._store = store

    def ensure_project_teams(
        self,
        *,
        project_id: object,
        organization_name: str,
        organization_id: int,
    ) -> dict[str, dict]:
        teams = self._client.request("GET", f"/orgs/{organization_name}/teams")
        if not isinstance(teams, list):
            raise ValueError("Gitea team list response is invalid")
        by_name = {
            str(item.get("name") or ""): item
            for item in teams
            if isinstance(item, dict)
        }
        result = {}
        for role, (team_name, permission) in TEAM_DEFINITIONS.items():
            remote = by_name.get(team_name)
            if remote is None:
                payload = {
                    "name": team_name,
                    "description": f"Tenon managed {role} team",
                    "includes_all_repositories": True,
                    "permission": permission,
                    "can_create_org_repo": False,
                }
                if permission != "admin":
                    payload["units_map"] = {
                        unit: permission for unit in _TEAM_REPOSITORY_UNITS
                    }
                remote = self._client.request(
                    "POST",
                    f"/orgs/{organization_name}/teams",
                    json=payload,
                )
            team_id = _positive_team_id(remote)
            if str(remote.get("name") or "") != team_name:
                raise ValueError("Gitea team response name mismatch")
            _validate_team_permissions(remote, permission)
            result[role] = self._store.save_team_mapping({
                "project_id": str(project_id),
                "organization_id": int(organization_id),
                "role": role,
                "team_id": team_id,
                "team_name": team_name,
                "permission": permission,
            })
        return result

    def set_project_write_enabled(
        self,
        *,
        project_id: object,
        enabled: bool,
    ) -> dict:
        if type(enabled) is not bool:
            raise ValueError("write team enabled flag is invalid")
        mapping = self._store.get_team_mapping(str(project_id), "write")
        if not mapping:
            raise LookupError("write team mapping is unavailable")
        target_permission = "write" if enabled else "read"
        team_id = _positive_team_id(mapping)
        remote = self._client.request("GET", f"/teams/{team_id}")
        if not isinstance(remote, dict):
            raise ValueError("Gitea team response is invalid")
        if _positive_team_id(remote) != team_id or remote.get("name") != "sm-write":
            raise ValueError("Gitea write team identity differs")
        if _has_team_permissions(remote, target_permission):
            if str(mapping.get("permission") or "") == target_permission:
                return dict(mapping)
            return self._store.save_team_mapping({
                "project_id": str(project_id),
                "organization_id": int(mapping["organization_id"]),
                "role": "write",
                "team_id": team_id,
                "team_name": "sm-write",
                "permission": target_permission,
                "last_synced_at": None,
            })
        payload = {
            "name": "sm-write",
            "description": str(remote.get("description") or "Tenon managed write team")[:255],
            "includes_all_repositories": True,
            "permission": "none",
            "can_create_org_repo": False,
            "units_map": {
                unit: target_permission for unit in _TEAM_REPOSITORY_UNITS
            },
        }
        updated = self._client.request("PATCH", f"/teams/{team_id}", json=payload)
        if not isinstance(updated, dict) or _positive_team_id(updated) != team_id:
            raise ValueError("Gitea write team update response is invalid")
        _validate_team_permissions(updated, target_permission)
        return self._store.save_team_mapping({
            "project_id": str(project_id),
            "organization_id": int(mapping["organization_id"]),
            "role": "write",
            "team_id": team_id,
            "team_name": "sm-write",
            "permission": target_permission,
            "last_synced_at": None,
        })


class MembershipService:
    def __init__(self, *, client, store):
        self._client = client
        self._store = store

    def add_member(self, *, project_id: object, role: str, username: str):
        fence = getattr(self._store, "project_retirement_fenced", None)
        if callable(fence) and fence(str(project_id)) is True:
            raise ValueError("project repository retirement fence is active")
        team_id = self._team_id(project_id, role)
        normalized_username = _username(username)
        return self._client.request("PUT", f"/teams/{team_id}/members/{normalized_username}")

    def remove_member(self, *, project_id: object, role: str, username: str):
        team_id = self._team_id(project_id, role)
        normalized_username = _username(username)
        try:
            return self._client.request("DELETE", f"/teams/{team_id}/members/{normalized_username}")
        except GiteaApiError as exc:
            if exc.status_code == 404:
                return None
            raise

    def _team_id(self, project_id: object, role: str) -> int:
        if role not in TEAM_DEFINITIONS:
            raise ValueError("role is invalid")
        mapping = self._store.get_team_mapping(str(project_id), role)
        if not mapping:
            raise LookupError("team mapping is unavailable")
        return _positive_team_id(mapping)


def _positive_team_id(value: object) -> int:
    if not isinstance(value, dict):
        raise ValueError("team id is invalid")
    raw = value["team_id"] if "team_id" in value else value.get("id")
    if isinstance(raw, bool):
        raise ValueError("team id is invalid")
    try:
        team_id = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("team id is invalid") from exc
    if team_id <= 0:
        raise ValueError("team id is invalid")
    return team_id


def _validate_team_permissions(team: dict, permission: str) -> None:
    actual_permission = str(team.get("permission") or "")
    if permission == "admin":
        if actual_permission != "admin":
            raise ValueError("Gitea team response permission mismatch")
        return
    if actual_permission != "none":
        raise ValueError("Gitea team response permission mismatch")
    units_map = team.get("units_map")
    if not isinstance(units_map, dict):
        raise ValueError("Gitea team response units_map is invalid")
    expected = {unit: permission for unit in _TEAM_REPOSITORY_UNITS}
    if units_map != expected:
        raise ValueError("Gitea team response unit permissions mismatch")


def _has_team_permissions(team: dict, permission: str) -> bool:
    try:
        _validate_team_permissions(team, permission)
    except ValueError:
        return False
    return True


def _username(value: object) -> str:
    text = str(value or "")
    if not _STABLE_USERNAME.fullmatch(text):
        raise ValueError("username is invalid")
    return text


__all__ = ["MembershipService", "TEAM_DEFINITIONS", "TeamService"]
