"""安全测试 fixtures — 固定权限组、用户、资源（LP 权限模型）。

除固定夹具外，本模块还提供按权限码授予 / 回收权限的通用助手，供安全测试与 Agent 测试
复用，避免各测试文件自行拼装 LP 组、节点与成员关系。
"""
from __future__ import annotations

from collections.abc import Iterable

from src.apps.auth.service import invalidate, invalidate_all
from src.apps.permission_manager.default_roles import SUPER_ADMIN_GROUP_KEY
from src.apps.permission_manager.engine.matcher import (
    expand_node_against_catalog,
    is_wildcard_node,
)
from src.apps.permission_manager.legacy_mapping import map_legacy_permission_code
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.permission_manager.services import PermissionSeedService
from src.apps.user_manager.models import User
from src.util.passwordUtils import encrypt_password

#: 内置超级管理员蓝图键（``is_superuser`` 由该键的全局成员关系推导）
SUPER_ADMIN_FIXTURE_NAME = "test_super_admin"

#: 固定权限组 → 期望授权（使用旧码声明后按 ``legacy_mapping`` 展开为 LP 节点）
SECURITY_GROUP_LEGACY_NODES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (SUPER_ADMIN_FIXTURE_NAME, ("all",)),
    ("test_admin_limited", ("viewAllNode", "editNode", "manageUser")),
    ("test_node_viewer", ("viewAllNode",)),
    ("test_node_operator", ("viewAllNode", "editNode")),
    ("test_file_reader", ("viewAllNode", "manageNodeFile")),
    ("test_docker_reader", ("viewAllNode", "manageNodeDocker")),
    ("test_ordinary_user", ()),
)

#: 固定权限组 → 权重（层级语义与内置蓝图一致：受限管理员高于运维类固定组，低于内置 admin）
SECURITY_GROUP_WEIGHTS: dict[str, int] = {
    "test_admin_limited": 400,
    "test_node_operator": 300,
    "test_node_viewer": 200,
    "test_file_reader": 200,
    "test_docker_reader": 200,
    "test_ordinary_user": 100,
}

#: 固定用户 → 权限组名
SECURITY_USER_GROUPS: tuple[tuple[str, str], ...] = (
    ("sec_super_admin", SUPER_ADMIN_FIXTURE_NAME),
    ("sec_admin_limited", "test_admin_limited"),
    ("sec_node_viewer", "test_node_viewer"),
    ("sec_node_operator", "test_node_operator"),
    ("sec_file_reader", "test_file_reader"),
    ("sec_docker_reader", "test_docker_reader"),
    ("sec_ordinary_user", "test_ordinary_user"),
)

#: 固定禁用用户用户名（用于验证禁用账户的会话与权限被拒绝）
DISABLED_USERNAME = "sec_disabled_user"


def _group_key(name: str) -> str:
    """把固定夹具的权限组名转换为权限组唯一 key。"""
    if name == SUPER_ADMIN_FIXTURE_NAME:
        return SUPER_ADMIN_GROUP_KEY
    if "(" in name and name.endswith(")"):
        return name[name.index("(") + 1 : -1]
    return name.lower().replace(" ", "_")


def expand_legacy_nodes(legacy_codes: tuple[str, ...]) -> tuple[str, ...]:
    """把旧权限码声明展开为去重后的 LP 权限节点元组。"""
    nodes: list[str] = []
    for code in legacy_codes:
        for node in map_legacy_permission_code(code):
            if node not in nodes:
                nodes.append(node)
    return tuple(nodes)


def ensure_permission_seed() -> None:
    """同步权限目录与内置权限组（含 ``super_admin`` 与 ``*`` 节点）。"""
    PermissionSeedService().sync_tables(apply_default_groups=True)
    invalidate_all()


def sync_group_access_grants() -> int:
    """把 ``GroupAccessPolicy`` 行同步为资源授权（走生产迁移逻辑）。

    ``GroupAccessPolicy`` 只是历史访问策略表，资源可见性由 ``ResourceGrant`` 决定；
    该迁移在生产由系统状态同步触发，测试中需显式执行。迁移标记会被重置，
    保证用例内先后创建的策略都能被同步（迁移本身幂等）。

    Returns:
        本轮新建的资源授权数量
    """
    from src.apps.core.authz.resource.cache import invalidate_resource_authz_cache
    from src.apps.core.authz.resource.migration import (
        MIGRATION_FLAG_KEY,
        migrate_legacy_group_policies_to_resource_grants,
    )
    from src.apps.setting.models import Settings

    Settings.objects.filter(key=MIGRATION_FLAG_KEY).update(value="0")
    result = migrate_legacy_group_policies_to_resource_grants()
    invalidate_resource_authz_cache()
    invalidate_all()
    return int(result.get("migrated_v1", 0))


def _active_catalog() -> tuple[str, ...]:
    """当前生效的权限码目录。"""
    return tuple(PermissionCode.objects.filter(active=True).values_list("code", flat=True))


def _node_hits_catalog(node: str, catalog: tuple[str, ...]) -> bool:
    """判断单个权限节点是否能命中权限目录。

    Args:
        node (str): LP 权限节点（可为通配符）
        catalog (tuple[str, ...]): 生效权限码元组

    Returns:
        命中返回 True
    """
    if node == "*":
        return True
    if is_wildcard_node(node):
        return bool(expand_node_against_catalog(node, catalog))
    return node in catalog


def expand_and_verify_nodes(codes: Iterable[str]) -> tuple[str, ...]:
    """把权限码声明展开为 LP 节点，并校验节点确实命中权限目录。

    权限目录由模块清单同步而来，测试数据库按用例重建，因此目录缺失时
    先补一次 ``sync_tables``，再对仍未命中的节点报错。

    Args:
        codes (Iterable[str]): 旧权限码或已点分的新权限节点（支持通配符）

    Returns:
        去重后的 LP 节点元组

    Raises:
        AssertionError: 存在无法命中任何权限码的节点（拼写错误或目录缺失）
    """
    nodes = expand_legacy_nodes(tuple(codes))
    catalog = _active_catalog()
    if any(not _node_hits_catalog(node, catalog) for node in nodes):
        ensure_permission_seed()
        catalog = _active_catalog()
    for node in nodes:
        if not _node_hits_catalog(node, catalog):
            if is_wildcard_node(node):
                raise AssertionError(f"权限节点通配符未命中任何权限码: {node}")
            raise AssertionError(f"权限节点不在权限目录中: {node}")
    return nodes


def get_or_create_test_group(
    key: str,
    *,
    name: str | None = None,
    builtin: bool = False,
) -> PermissionGroup:
    """按 key 取得或创建测试权限组。

    Args:
        key (str): 权限组唯一 key
        name (str | None): 组名（缺省与 key 相同）
        builtin (bool): 是否标记为内置组

    Returns:
        权限组实例
    """
    group, created = PermissionGroup.objects.get_or_create(
        key=key,
        defaults={"name": name or key, "builtin": builtin},
    )
    if not created and name and group.name != name:
        group.name = name
        group.save(update_fields=["name"])
    return group


def _write_group_nodes(group: PermissionGroup, nodes: tuple[str, ...]) -> None:
    """为权限组写入全局上下文的授权节点（幂等）。"""
    for node in nodes:
        GroupPermissionNode.objects.get_or_create(
            group=group,
            node=node,
            context_hash="global",
            defaults={"value": True, "contexts": {}},
        )


def set_group_codes(group: PermissionGroup, *codes: str) -> PermissionGroup:
    """用给定权限码整体替换权限组节点集合。

    Args:
        group (PermissionGroup): 目标权限组
        codes (str): 旧权限码或新权限节点

    Returns:
        目标权限组
    """
    nodes = expand_and_verify_nodes(codes)
    GroupPermissionNode.objects.filter(group=group).delete()
    _write_group_nodes(group, nodes)
    invalidate_all()
    return group


def grant_group_codes(group: PermissionGroup, *codes: str) -> PermissionGroup:
    """向权限组增量追加权限码（幂等，不影响既有节点）。

    Args:
        group (PermissionGroup): 目标权限组
        codes (str): 旧权限码或新权限节点

    Returns:
        目标权限组
    """
    _write_group_nodes(group, expand_and_verify_nodes(codes))
    invalidate_all()
    return group


def assign_user_group(user: User, group: PermissionGroup) -> None:
    """把用户加入权限组（全局上下文）并失效该用户的权限快照。

    Args:
        user (User): 目标用户
        group (PermissionGroup): 目标权限组
    """
    UserGroupMembership.objects.get_or_create(
        user=user,
        group=group,
        context_hash="global",
        defaults={"contexts": {}},
    )
    invalidate(user.pk)


def grant_user_codes(
    user: User,
    *codes: str,
    group_key: str | None = None,
    group_name: str | None = None,
) -> PermissionGroup:
    """为用户创建（或复用）专属权限组并授予权限码。

    Args:
        user (User): 目标用户
        codes (str): 旧权限码或新权限节点
        group_key (str | None): 权限组 key，缺省按用户维度生成
        group_name (str | None): 权限组名称，缺省与 key 相同

    Returns:
        承载授权结果的权限组
    """
    key = group_key or f"test_user_{user.pk}_perms"
    group = get_or_create_test_group(key, name=group_name or key)
    grant_group_codes(group, *codes)
    assign_user_group(user, group)
    return group


def revoke_user_codes(user: User, *codes: str) -> None:
    """回收用户所在权限组中的指定权限节点。

    Args:
        user (User): 目标用户
        codes (str): 旧权限码或新权限节点
    """
    nodes = expand_and_verify_nodes(codes)
    group_ids = UserGroupMembership.objects.filter(user=user).values_list("group_id", flat=True)
    GroupPermissionNode.objects.filter(group_id__in=list(group_ids), node__in=list(nodes)).delete()
    invalidate(user.pk)


def make_user_super_admin(user: User) -> PermissionGroup:
    """把用户加入内置超级管理员组（``is_superuser`` 由此推导）。

    Args:
        user (User): 目标用户

    Returns:
        内置 ``super_admin`` 权限组
    """
    if not PermissionGroup.objects.filter(key=SUPER_ADMIN_GROUP_KEY).exists():
        ensure_permission_seed()
    group = PermissionGroup.objects.get(key=SUPER_ADMIN_GROUP_KEY)
    assign_user_group(user, group)
    return group


def _sync_groups() -> dict[str, PermissionGroup]:
    """按固定清单同步权限组的启用状态、权重与授权节点。"""
    groups: dict[str, PermissionGroup] = {}
    for name, legacy_codes in SECURITY_GROUP_LEGACY_NODES:
        key = _group_key(name)
        group = get_or_create_test_group(
            key,
            name=None if key == SUPER_ADMIN_GROUP_KEY else name,
            builtin=key == SUPER_ADMIN_GROUP_KEY,
        )
        update_fields: list[str] = []
        if group.disable:
            group.disable = False
            update_fields.append("disable")
        weight = SECURITY_GROUP_WEIGHTS.get(name)
        if weight is not None and group.weight != weight:
            group.weight = weight
            update_fields.append("weight")
        if update_fields:
            group.save(update_fields=update_fields)
        set_group_codes(group, *legacy_codes)
        groups[name] = group
    return groups


def _ensure_user(username: str, *, email: str, disable: bool = False) -> User:
    """取得或创建固定测试用户，并按需同步禁用状态。"""
    hashed, salt = encrypt_password("TestPass123!")
    user, created = User.objects.get_or_create(
        userName=username,
        defaults={
            "realName": username,
            "email": email,
            "password": hashed,
            "passwordSalt": salt,
            "isNewUser": False,
            "disable": disable,
        },
    )
    if not created and user.disable != disable:
        user.disable = disable
        user.save(update_fields=["disable"])
    return user


def create_security_fixtures() -> tuple[dict[str, User], dict[str, PermissionGroup]]:
    """创建安全测试所需的固定数据。

    Returns:
        ``(users, groups)`` — 键为固定用户名 / 权限组名，供既有安全测试直接索引。
    """
    PermissionSeedService().sync_tables(apply_default_groups=True)
    invalidate_all()
    groups = _sync_groups()

    users: dict[str, User] = {}
    for username, group_name in SECURITY_USER_GROUPS:
        user = _ensure_user(username, email=f"{username}@test.local")
        assign_user_group(user, groups[group_name])
        users[username] = user

    disabled_user = _ensure_user(
        DISABLED_USERNAME,
        email="sec_disabled@test.local",
        disable=True,
    )
    assign_user_group(disabled_user, groups["test_ordinary_user"])
    users[DISABLED_USERNAME] = disabled_user

    return users, groups
