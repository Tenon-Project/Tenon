"""成员与团队服务。

在 Gitea 组织内维护 read/write/admin 三个稳定团队，并管理项目
成员在对应团队中的加入与移除。
"""

from __future__ import annotations

from src.plugin_sdk.optional_member import read_optional_member
import re

from ..client import GiteaApiError


# 角色到（团队名, 权限）的固定映射，团队名在 Gitea 侧保持稳定。
TEAM_DEFINITIONS = {
    "read": ("sm-read", "read"),
    "write": ("sm-write", "write"),
    "admin": ("sm-admin", "admin"),
}
# 非 admin 团队按仓库单元（unit）逐项授权，admin 团队整体授权。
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
    """团队服务：确保项目三角色团队存在并管理写权限开关。"""

    def __init__(self, *, client, store):
        """初始化服务依赖。

        Args:
            client: Gitea API 客户端。
            store: 团队映射存储仓储。
        """
        self._client = client
        self._store = store

    def ensure_project_teams(
        self,
        *,
        project_id: object,
        organization_name: str,
        organization_id: int,
    ) -> dict[str, dict]:
        """确保项目组织下三个角色团队存在，缺失时创建。

        Args:
            project_id: 项目 UUID。
            organization_name: Gitea 组织名。
            organization_id: Gitea 组织 ID。

        Returns:
            角色到团队映射记录字典的映射。

        Raises:
            ValueError: 团队列表响应非法、团队名不匹配、团队 ID 非法
                或权限校验失败。
        """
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
        """切换项目 write 团队的启用状态（启用为 write，停用降级为 read）。

        Args:
            project_id: 项目 UUID。
            enabled: 是否启用写权限。

        Returns:
            更新后的 write 团队映射记录。

        Raises:
            ValueError: enabled 非布尔值、Gitea 团队响应非法或身份不一致。
            LookupError: write 团队映射不可用。
        """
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
    """成员服务：把项目成员加入或移出对应角色的 Gitea 团队。"""

    def __init__(self, *, client, store):
        """初始化服务依赖。

        Args:
            client: Gitea API 客户端。
            store: 团队映射存储仓储。
        """
        self._client = client
        self._store = store

    def add_member(self, *, project_id: object, role: str, username: str):
        """把成员加入项目对应角色的团队。

         Args:
             project_id: 项目 UUID。
             role: 角色，须为 TEAM_DEFINITIONS 中的键。
             username: 稳定的 Gitea 用户名（sm-u-<id> 形式）。

         Returns:
             Gitea API 的加入结果。

         Raises:
             ValueError: 项目退役围栏已激活、角色或用户名非法。
             LookupError: 团队映射不可用。
        """
        fence = read_optional_member(self._store, lambda member: member.project_retirement_fenced, None)
        if callable(fence) and fence(str(project_id)) is True:
            raise ValueError("project repository retirement fence is active")
        team_id = self._team_id(project_id, role)
        normalized_username = _username(username)
        return self._client.request("PUT", f"/teams/{team_id}/members/{normalized_username}")

    def remove_member(self, *, project_id: object, role: str, username: str):
        """把成员从项目对应角色的团队移除；成员已不存在（404）时返回 ``None``。

        Args:
            project_id: 项目 UUID。
            role: 角色，须为 ``TEAM_DEFINITIONS`` 中的键。
            username: 稳定的 Gitea 用户名。

        Returns:
            Gitea API 的移除结果；成员不存在时返回 ``None``。

        Raises:
            GiteaApiError: 除 404 以外的移除失败。
            ValueError: 角色或用户名非法。
            LookupError: 团队映射不可用。
        """
        team_id = self._team_id(project_id, role)
        normalized_username = _username(username)
        try:
            return self._client.request("DELETE", f"/teams/{team_id}/members/{normalized_username}")
        except GiteaApiError as exc:
            if exc.status_code == 404:
                return None
            raise

    def _team_id(self, project_id: object, role: str) -> int:
        """解析项目指定角色对应的 Gitea 团队 ID。

        Args:
            project_id: 项目 UUID。
            role: 角色名。

        Returns:
            正整数团队 ID。

        Raises:
            ValueError: 角色不在定义集合内或团队 ID 非法。
            LookupError: 团队映射不可用。
        """
        if role not in TEAM_DEFINITIONS:
            raise ValueError("role is invalid")
        mapping = self._store.get_team_mapping(str(project_id), role)
        if not mapping:
            raise LookupError("team mapping is unavailable")
        return _positive_team_id(mapping)


def _positive_team_id(value: object) -> int:
    """从团队映射或 Gitea 响应中提取正整数团队 ID。

    Args:
        value: 团队映射字典或 Gitea 团队响应。

    Returns:
        正整数团队 ID。

    Raises:
        ValueError: 值不是字典、ID 为布尔值、无法转整数或非正数。
    """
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
    """校验 Gitea 团队响应的权限与仓库单元授权是否符合预期。

    Args:
        team: Gitea 团队响应字典。
        permission: 期望权限（admin 时整体校验，其余按单元校验）。

    Raises:
        ValueError: 权限不匹配、units_map 缺失或与期望单元授权不一致。
    """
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
    """判断团队当前权限是否已符合期望（不抛错的宽松校验）。

    Args:
        team: Gitea 团队响应字典。
        permission: 期望权限。

    Returns:
        权限校验通过返回 ``True``，否则返回 ``False``。
    """
    try:
        _validate_team_permissions(team, permission)
    except ValueError:
        return False
    return True


def _username(value: object) -> str:
    """校验稳定的 Gitea 用户名格式。

    Args:
        value: 待校验的用户名原始值。

    Returns:
        符合 ``sm-u-<正整数>`` 格式的用户名。

    Raises:
        ValueError: 用户名不符合稳定格式。
    """
    text = str(value or "")
    if not _STABLE_USERNAME.fullmatch(text):
        raise ValueError("username is invalid")
    return text


__all__ = ["MembershipService", "TEAM_DEFINITIONS", "TeamService"]
