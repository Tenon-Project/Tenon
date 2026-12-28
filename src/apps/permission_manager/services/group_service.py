"""LP 权限组业务服务：CRUD、权重、DAG 继承环检测、节点批处理与继承图谱。"""
from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone as dt_timezone
from typing import Any

from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.permission_manager.default_roles import SUPER_ADMIN_GROUP_KEY
from src.apps.permission_manager.engine import (
    InvalidPermissionContextError,
    InvalidPermissionNodeError,
    compile_group_snapshot,
    compile_user_snapshot,
    resolve_effective_codes,
    validate_contexts,
    validate_node_pattern,
)
from src.apps.permission_manager.models import (
    GroupInheritance,
    GroupPermissionNode,
    PermissionCacheState,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
    compute_context_hash,
)
from src.apps.user_manager.services.admin_guard import (
    group_weight_exceeds_operator,
    nodes_exceed_operator,
    operator_inherits_group,
    role_exceeds_operator,
    snapshot_exceeds_operator,
)
from src.util.messages import (
    MSG_PERM_CANNOT_DELETE_BUILTIN,
    MSG_PERM_CANNOT_DISABLE_BUILTIN,
    MSG_PERM_CANNOT_DISABLE_OWN,
    MSG_PERM_CANNOT_EDIT_BUILTIN,
    MSG_PERM_CONTEXT_INVALID,
    MSG_PERM_EXPIRY_INVALID,
    MSG_PERM_GROUP_EXISTS,
    MSG_PERM_GROUP_IN_USE,
    MSG_PERM_GROUP_NOT_FOUND,
    MSG_PERM_INHERITANCE_CYCLE,
    MSG_PERM_INHERITANCE_SELF,
    MSG_PERM_NODE_INVALID,
    MSG_PERM_SUPER_CREATE_DENIED,
    MSG_PERM_SUPER_DELETE_DENIED,
    MSG_PERM_SUPER_EDIT_DENIED,
    MSG_PERM_SUPER_GRANT_DENIED,
    MSG_PERM_WEIGHT_EXCEEDED,
    MSG_PERM_WILDCARD_ESCALATION,
)

#: 乐观锁版本冲突消息键（前端按该键翻译，缺失时回退到 ``fallback`` 文案）。
MSG_PERM_VERSION_CONFLICT = "api.permission.versionConflict"
#: 非超管变更组权限后，若携带 deny 的组直接/间接影响超过该阈值用户，fail-closed 拒绝修改。
_MAX_AFFECTED_USER_CEILING_CHECKS = 200


class PermissionServiceError(Exception):
    """权限管理服务操作抛出的业务异常。"""

    def __init__(self, message_key: str, fallback: str, *, code: str = "BAD_REQUEST", http_status: int = 400):
        """初始化权限服务异常。

        Args:
            message_key: 国际化消息键。
            fallback: 可读的回退错误文案。
            code: 机器可读错误码。
            http_status: 建议的 HTTP 响应状态码。
        """
        super().__init__(fallback)
        self.message_key = message_key
        self.fallback = fallback
        self.code = code
        self.http_status = http_status


def parse_optional_expiry(raw: Any, *, allow_existing_dt: datetime | None = None) -> datetime | None:
    """解析可选的过期时间。

    已存在的过期时间完全未修改（标准化至 UTC 秒级一致）时允许原样提交，避免历史过期时间阻止其他字段保存；
    非法日历值统一转为校验异常。

    Args:
        raw: 待解析值（``None``、空串、ISO 字符串或 ``datetime``）。
        allow_existing_dt: 当前已存储的过期时间，仅在此值未被修改时放行。

    Returns:
        带时区的 ``datetime`` 对象，空输入时返回 None。

    Raises:
        PermissionServiceError: 格式无效或新增/修改为过去时间时抛出。
    """
    if raw in (None, ""):
        return None
    if isinstance(raw, datetime):
        dt = raw
    elif isinstance(raw, str):
        try:
            dt = parse_datetime(raw.strip())
        except (ValueError, TypeError):
            dt = None
    else:
        dt = None
    if dt is None:
        raise PermissionServiceError(MSG_PERM_EXPIRY_INVALID, "过期时间格式无效", code="INVALID_EXPIRY")
    if timezone.is_naive(dt):
        dt = timezone.make_aware(dt, timezone.get_current_timezone())
    if dt <= timezone.now():
        if allow_existing_dt is not None:
            existing_aware = (
                timezone.make_aware(allow_existing_dt, timezone.get_current_timezone())
                if timezone.is_naive(allow_existing_dt)
                else allow_existing_dt
            )
            if (
                dt.astimezone(dt_timezone.utc).replace(microsecond=0)
                == existing_aware.astimezone(dt_timezone.utc).replace(microsecond=0)
            ):
                return allow_existing_dt
        raise PermissionServiceError(MSG_PERM_EXPIRY_INVALID, "过期时间必须晚于当前时间", code="INVALID_EXPIRY")
    return dt


def _acquire_inheritance_graph_lock() -> None:
    """获取继承图全局串行行锁，保证并发环检测与拓扑变更无反向锁序死锁。"""
    row, _ = PermissionCacheState.objects.get_or_create(
        key="permission_snapshot",
        defaults={"dirty": False, "pending_user_ids": [], "generation": "", "version": 1},
    )
    PermissionCacheState.objects.select_for_update().get(id=row.id)


def _check_expected_updated_at(group: PermissionGroup, expected: Any) -> None:
    """严格校验乐观锁时间戳（``expectedUpdatedAt``）。

    Args:
        group: 已加锁的 ``PermissionGroup`` 实例。
        expected: 期望的 ISO 时间戳字符串或 ``datetime``；传 None 时跳过校验。

    Raises:
        PermissionServiceError: 为空串、格式非法、版本缺失或不一致时抛出 409 冲突。
    """
    if expected is None:
        return
    if expected == "":
        raise PermissionServiceError(
            MSG_PERM_VERSION_CONFLICT,
            "版本标识不能为空",
            code="VERSION_CONFLICT",
            http_status=409,
        )
    if isinstance(expected, datetime):
        expected_dt = expected
    elif isinstance(expected, str):
        try:
            expected_dt = parse_datetime(expected.strip())
        except (ValueError, TypeError):
            expected_dt = None
    else:
        expected_dt = None
    if expected_dt is None:
        raise PermissionServiceError(
            MSG_PERM_VERSION_CONFLICT,
            "版本标识格式无效",
            code="VERSION_CONFLICT",
            http_status=409,
        )
    if timezone.is_naive(expected_dt):
        expected_dt = timezone.make_aware(expected_dt, timezone.get_current_timezone())
    if group.updated_at is None:
        raise PermissionServiceError(
            MSG_PERM_VERSION_CONFLICT,
            "权限组版本信息缺失，请刷新后重试",
            code="VERSION_CONFLICT",
            http_status=409,
        )
    actual_dt = (
        timezone.make_aware(group.updated_at, timezone.get_current_timezone())
        if timezone.is_naive(group.updated_at)
        else group.updated_at
    )
    if actual_dt.astimezone(dt_timezone.utc) != expected_dt.astimezone(dt_timezone.utc):
        raise PermissionServiceError(
            MSG_PERM_VERSION_CONFLICT,
            "权限组已被其他人修改，请刷新后重试",
            code="VERSION_CONFLICT",
            http_status=409,
        )


def _check_expected_version(
    group: PermissionGroup,
    *,
    expected_revision: int | None = None,
    expected_updated_at: Any = None,
) -> None:
    """校验权限组乐观锁（优先精确整型 ``revision``，兼容 ``expectedUpdatedAt``）。

    Args:
        group: 已加锁的 ``PermissionGroup`` 实例。
        expected_revision: 可选的期望整型修订号。
        expected_updated_at: 可选的期望 ``updated_at`` 时间戳。

    Raises:
        PermissionServiceError: 任一版本校验不匹配时抛出 409 冲突。
    """
    if expected_revision is not None:
        actual_rev = int(getattr(group, "revision", 1) or 1)
        if actual_rev != int(expected_revision):
            raise PermissionServiceError(
                MSG_PERM_VERSION_CONFLICT,
                "权限组已被其他人修改，请刷新后重试",
                code="VERSION_CONFLICT",
                http_status=409,
            )
    _check_expected_updated_at(group, expected_updated_at)


def _bump_group_revision(group_id: int) -> None:
    """在同一事务内递增权限组修订号并刷新 ``updated_at``。

    Args:
        group_id: 目标权限组 ID。
    """
    PermissionGroup.objects.filter(id=group_id).update(
        revision=F("revision") + 1,
        updated_at=timezone.now(),
    )


def _collect_descendant_group_ids(group_id: int, *, now: datetime | None = None) -> list[int]:
    """沿着激活继承图（过滤已过期继承边）向下收集全部直接/间接子组 ID。

    Args:
        group_id: 根祖先权限组 ID。
        now: 可选的用于过滤过期继承边的参考时间点。

    Returns:
        按广度优先顺序排列的子组 ID 列表。
    """
    current_time = now or timezone.now()
    children_by_parent: dict[int, list[int]] = {}
    for cid, pid in (
        GroupInheritance.objects.filter(Q(expires_at__isnull=True) | Q(expires_at__gt=current_time))
        .values_list("child_id", "parent_id")
    ):
        children_by_parent.setdefault(int(pid), []).append(int(cid))
    visited: set[int] = set()
    queue: deque[int] = deque(children_by_parent.get(int(group_id), ()))
    ordered: list[int] = []
    while queue:
        cid = queue.popleft()
        if cid in visited or cid == int(group_id):
            continue
        visited.add(cid)
        ordered.append(cid)
        for nxt in children_by_parent.get(cid, ()):
            if nxt not in visited:
                queue.append(nxt)
    return ordered


def _assert_group_within_ceiling(operator, group_id: int, *, check_downstream: bool = True) -> None:
    """事务内后置校验：权限组自身、活跃下游子组与受影响成员均不得超出操作者天花板。

    Args:
        operator: 执行变更的操作者用户。
        group_id: 被修改的权限组 ID。
        check_downstream: 是否同时校验活跃下游继承组及受影响成员。

    Raises:
        PermissionServiceError: 任一快照超出操作者天花板或受影响用户过多时抛出。
    """
    if authz.is_superuser(operator):
        return
    if operator_inherits_group(operator, group_id):
        raise PermissionServiceError(
            MSG_PERM_SUPER_GRANT_DENIED,
            "无法修改自身所属或继承链上的权限组",
            code="PERMISSION_ESCALATION_DENIED",
            http_status=403,
        )
    op_at_fn = lambda dt: compile_user_snapshot(operator.id, now=dt, use_cache=False)
    if snapshot_exceeds_operator(
        operator,
        compile_group_snapshot(group_id, use_cache=False),
        compile_target_at=lambda dt, gid=int(group_id): compile_group_snapshot(gid, now=dt, use_cache=False),
        compile_operator_at=op_at_fn,
    ):
        raise PermissionServiceError(
            MSG_PERM_SUPER_GRANT_DENIED,
            "变更后的权限组最终权限超出操作者范围",
            code="PERMISSION_ESCALATION_DENIED",
            http_status=403,
        )
    if not check_downstream:
        return

    now = timezone.now()
    descendant_ids = _collect_descendant_group_ids(group_id, now=now)
    if descendant_ids:
        active_descendants = list(
            PermissionGroup.objects.filter(id__in=descendant_ids, disable=False).values_list("id", flat=True)
        )
        for child_gid in active_descendants:
            cg = int(child_gid)
            if snapshot_exceeds_operator(
                operator,
                compile_group_snapshot(cg, use_cache=False),
                compile_target_at=lambda dt, target_gid=cg: compile_group_snapshot(target_gid, now=dt, use_cache=False),
                compile_operator_at=op_at_fn,
            ):
                raise PermissionServiceError(
                    MSG_PERM_SUPER_GRANT_DENIED,
                    "变更导致下游继承权限组权限超出操作者范围",
                    code="PERMISSION_ESCALATION_DENIED",
                    http_status=403,
                )

    scope_group_ids = [int(group_id), *descendant_ids]
    affected_uids = list(
        UserGroupMembership.objects.filter(
            Q(expires_at__isnull=True) | Q(expires_at__gt=now),
            group_id__in=scope_group_ids,
            user__disable=False,
        )
        .values_list("user_id", flat=True)
        .distinct()[: _MAX_AFFECTED_USER_CEILING_CHECKS + 1]
    )
    if len(affected_uids) > _MAX_AFFECTED_USER_CEILING_CHECKS:
        raise PermissionServiceError(
            MSG_PERM_SUPER_GRANT_DENIED,
            "受影响成员数量过大，无法验证完整权限边界，需超级管理员操作",
            code="PERMISSION_ESCALATION_DENIED",
            http_status=403,
        )
    for uid in affected_uids:
        target_uid = int(uid)
        snap = compile_user_snapshot(target_uid, use_cache=False)
        if not snap.is_superuser and snapshot_exceeds_operator(
            operator,
            snap,
            compile_target_at=lambda dt, u=target_uid: compile_user_snapshot(u, now=dt, use_cache=False),
            compile_operator_at=op_at_fn,
        ):
            raise PermissionServiceError(
                MSG_PERM_SUPER_GRANT_DENIED,
                "变更导致组合成员最终权限超出操作者范围",
                code="PERMISSION_ESCALATION_DENIED",
                http_status=403,
            )


def derive_group_key(name: str, explicit_key: str = "") -> str:
    """从显式键或显示名称中推导规范化的小写权限组键。

    Args:
        name: 权限组显示名称（支持 ``"标签(key)"`` 后缀格式）。
        explicit_key: 可选显式键，优先于 ``name``。

    Returns:
        去空白后的小写权限组键字符串。
    """
    raw = str(explicit_key or "").strip()
    if not raw:
        if "(" in name and name.endswith(")"):
            raw = name[name.index("(") + 1 : -1].strip()
        else:
            raw = name.strip().lower().replace(" ", "_")
    return raw.lower()


def _detect_inheritance_cycle(child_id: int, new_parent_ids: set[int]) -> bool:
    """检查为 ``child_id`` 设置 ``new_parent_ids`` 是否会产生继承环。

    Args:
        child_id: 待替换父组的子权限组 ID。
        new_parent_ids: 拟议的新父组 ID 集合。

    Returns:
        会产生循环继承时返回 True，否则返回 False。
    """
    if child_id in new_parent_ids:
        return True
    links = list(GroupInheritance.objects.exclude(child_id=child_id).values_list("child_id", "parent_id"))
    graph: dict[int, list[int]] = {}
    for c_id, p_id in links:
        graph.setdefault(c_id, []).append(p_id)
    graph[child_id] = list(new_parent_ids)

    visited: set[int] = set()
    queue: deque[int] = deque(new_parent_ids)
    while queue:
        curr = queue.popleft()
        if curr == child_id:
            return True
        if curr in visited:
            continue
        visited.add(curr)
        for nxt in graph.get(curr, ()):
            if nxt not in visited:
                queue.append(nxt)
    return False


def serialize_group_summary(group: PermissionGroup, *, member_count: int = 0, node_count: int = 0, parent_keys: list[str] | None = None) -> dict[str, Any]:
    """将权限组序列化为列表与详情共用的摘要字典。

    Args:
        group: 权限组模型实例。
        member_count: 组成员总数。
        node_count: 组直属权限节点总数。
        parent_keys: 可选的直属父组键列表。

    Returns:
        面向接口的权限组摘要字典。
    """
    return {
        "id": group.id,
        "key": group.key,
        "name": group.name,
        "nameKey": group.name_key,
        "description": group.description,
        "weight": group.weight,
        "badgeColor": group.badge_color,
        "builtin": group.builtin,
        "disable": group.disable,
        "revision": int(getattr(group, "revision", 1) or 1),
        "creator": group.creator.userName if group.creator else None,
        "createdAt": group.created_at,
        "updatedAt": group.updated_at,
        "memberCount": member_count,
        "nodeCount": node_count,
        "parents": parent_keys or [],
    }


def serialize_group_node(node: GroupPermissionNode) -> dict[str, Any]:
    """将 ``GroupPermissionNode`` 序列化为 API 字典。

    Args:
        node: 权限组节点模型实例。

    Returns:
        描述权限节点的字典。
    """
    return {
        "id": node.id,
        "node": node.node,
        "value": node.value,
        "contexts": node.contexts or {},
        "expiresAt": node.expires_at,
        "remark": node.remark,
        "createdAt": node.created_at,
        "updatedAt": node.updated_at,
    }


def serialize_inheritance(link: GroupInheritance) -> dict[str, Any]:
    """将 ``GroupInheritance`` 继承边序列化为 API 字典。

    Args:
        link: 已加载 ``parent`` 的继承边实例。

    Returns:
        描述父级继承关系的字典。
    """
    return {
        "id": link.id,
        "parentId": link.parent_id,
        "parentKey": link.parent.key,
        "parentName": link.parent.name,
        "parentNameKey": link.parent.name_key,
        "parentWeight": link.parent.weight,
        "contexts": link.contexts or {},
        "expiresAt": link.expires_at,
    }


def get_group_detail(
    group_id: int,
    *,
    preview_context: Mapping[str, str] | None = None,
    include_member_email: bool = False,
) -> dict[str, Any]:
    """获取权限组完整元数据、父级继承关系、直属节点、成员预览与生效权限。

    Args:
        group_id: 目标权限组 ID。
        preview_context: 可选的生效权限解析上下文映射。
        include_member_email: 成员预览中是否包含邮箱地址。

    Returns:
        供 API 响应使用的权限组详情字典。

    Raises:
        PermissionServiceError: 权限组不存在时抛出。
    """
    group = PermissionGroup.objects.select_related("creator").filter(id=group_id).first()
    if group is None:
        raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "权限组不存在", code="NOT_FOUND", http_status=404)

    parents = list(
        GroupInheritance.objects.filter(child=group)
        .select_related("parent")
        .order_by("-parent__weight", "parent_id")
    )
    direct_nodes = list(GroupPermissionNode.objects.filter(group=group).order_by("node", "id"))
    member_qs = UserGroupMembership.objects.filter(group=group).select_related("user").order_by("user_id")
    member_count = member_qs.count()
    member_previews = [
        {
            "membershipId": item.id,
            "id": item.user_id,
            "userName": item.user.userName,
            "realName": item.user.realName,
            "email": item.user.email if include_member_email else None,
            "disable": bool(item.user.disable),
            "contexts": item.contexts or {},
            "expiresAt": item.expires_at,
        }
        for item in member_qs[:20]
    ]

    from src.apps.auth.service import get_active_permission_codes

    snapshot = compile_group_snapshot(group.id)
    catalog_codes = get_active_permission_codes()
    decisions = resolve_effective_codes(snapshot, catalog_codes, context=preview_context)
    effective_permissions = {
        code: {
            "allowed": dec.allowed,
            "value": dec.value,
            "reason": dec.reason,
            "sourceGroupKey": dec.matched_rule.source_group_key if dec.matched_rule else "",
            "sourceGroupName": dec.matched_rule.source_group_name if dec.matched_rule else "",
            "matchedNode": dec.matched_rule.node if dec.matched_rule else "",
            "weight": dec.matched_rule.weight if dec.matched_rule else 0,
            "inheritanceChain": list(dec.matched_rule.inheritance_chain) if dec.matched_rule else [],
            "expiresAt": (
                datetime.fromtimestamp(dec.matched_rule.expires_at_ts, tz=dt_timezone.utc).isoformat()
                if (dec.matched_rule and dec.matched_rule.expires_at_ts is not None)
                else None
            ),
        }
        for code, dec in decisions.items()
        if dec.value is not None or dec.reason == "super_admin"
    }

    return {
        **serialize_group_summary(
            group,
            member_count=member_count,
            node_count=len(direct_nodes),
            parent_keys=[link.parent.key for link in parents],
        ),
        "parentLinks": [serialize_inheritance(link) for link in parents],
        "nodes": [serialize_group_node(item) for item in direct_nodes],
        "members": member_previews,
        "effectivePermissions": effective_permissions,
    }


def create_group(
    operator,
    *,
    name: str,
    key: str = "",
    description: str = "",
    weight: int = 100,
    badge_color: str = "",
    disable: bool = False,
    parent_ids: Sequence[int] = (),
    parents: Sequence[Mapping[str, Any]] | None = None,
    nodes: Sequence[Mapping[str, Any]] = (),
) -> PermissionGroup:
    """创建权限组及其可选的父级继承关系与初始权限节点。

    Args:
        operator: 执行创建的操作者用户。
        name: 权限组唯一显示名称。
        key: 可选显式唯一组键。
        description: 可选权限组描述。
        weight: 权限优先级数值权重。
        badge_color: 可选界面徽章颜色标记。
        disable: 初始是否禁用。
        parent_ids: 仅在 ``parents`` 为 None 时使用的扁平父组 ID 列表。
        parents: 可选的含上下文与过期时间的父级继承边列表。
        nodes: 可选的初始权限节点条目序列。

    Returns:
        新建的 ``PermissionGroup`` 实例。

    Raises:
        PermissionServiceError: 校验失败、重名、父组缺失或触发防提权拦截时抛出。
    """
    clean_name = str(name or "").strip()
    clean_key = derive_group_key(clean_name, key)
    if not clean_name or not clean_key:
        raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "权限组名称或 key 不能为空")
    if PermissionGroup.objects.filter(name__iexact=clean_name).exists() or PermissionGroup.objects.filter(key__iexact=clean_key).exists():
        raise PermissionServiceError(MSG_PERM_GROUP_EXISTS, "权限组已存在", code="GROUP_EXISTS")

    if not authz.is_superuser(operator):
        if clean_key == SUPER_ADMIN_GROUP_KEY:
            raise PermissionServiceError(MSG_PERM_SUPER_CREATE_DENIED, "非超管无法创建 super_admin 组", code="PERMISSION_ESCALATION_DENIED", http_status=403)
        if group_weight_exceeds_operator(operator, weight):
            raise PermissionServiceError(MSG_PERM_WEIGHT_EXCEEDED, "无法创建权重高于或等于自身的权限组", code="PERMISSION_ESCALATION_DENIED", http_status=403)

    normalized_nodes = _validate_node_entries(nodes)
    if normalized_nodes and nodes_exceed_operator(operator, normalized_nodes):
        raise PermissionServiceError(MSG_PERM_WILDCARD_ESCALATION, "待授予的权限节点超出操作者权限范围", code="PERMISSION_ESCALATION_DENIED", http_status=403)

    parent_links_to_create: list[dict[str, Any]] = []
    needed_pids: set[int] = set()
    if parents is not None:
        seen_parent_edges: set[tuple[int, str]] = set()
        for entry in parents:
            pid = int(entry.get("parentId") or entry.get("parent_id") or 0)
            if pid <= 0:
                raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "父组 ID 无效")
            try:
                ctx = validate_contexts(entry.get("contexts"))
            except InvalidPermissionContextError as exc:
                raise PermissionServiceError(MSG_PERM_CONTEXT_INVALID, str(exc), code="INVALID_CONTEXT") from exc
            chash = compute_context_hash(ctx)
            if (pid, chash) in seen_parent_edges:
                raise PermissionServiceError(
                    MSG_PERM_CONTEXT_INVALID,
                    "同一请求中包含重复的父组与上下文继承关系",
                    code="DUPLICATE_ENTRY",
                )
            seen_parent_edges.add((pid, chash))
            exp = parse_optional_expiry(entry.get("expiresAt") or entry.get("expires_at"))
            needed_pids.add(pid)
            parent_links_to_create.append({
                "parent_id": pid,
                "contexts": ctx,
                "context_hash": chash,
                "expires_at": exp,
            })
    else:
        unique_pids = list(dict.fromkeys(int(pid) for pid in parent_ids))
        for pid in unique_pids:
            needed_pids.add(pid)
            parent_links_to_create.append({
                "parent_id": pid,
                "contexts": {},
                "context_hash": "global",
                "expires_at": None,
            })

    now = timezone.now()
    with transaction.atomic():
        _acquire_inheritance_graph_lock()
        parent_map = (
            {pg.id: pg for pg in PermissionGroup.objects.select_for_update().filter(id__in=sorted(needed_pids)).order_by("id")}
            if needed_pids
            else {}
        )
        if len(parent_map) != len(needed_pids):
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "指定的父组不存在", code="NOT_FOUND", http_status=404)
        for pid in sorted(needed_pids):
            assignments = [
                (link["contexts"], link["expires_at"])
                for link in parent_links_to_create
                if link["parent_id"] == pid and not (link["expires_at"] is not None and link["expires_at"] <= now)
            ]
            if role_exceeds_operator(operator, pid, assignments=assignments):
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "无法继承超出自身权限或权重的父组", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        group = PermissionGroup.objects.create(
            key=clean_key,
            name=clean_name,
            description=str(description or "").strip()[:500],
            weight=int(weight),
            badge_color=str(badge_color or "").strip()[:32],
            creator=operator,
            disable=bool(disable),
            builtin=False,
        )
        for link in parent_links_to_create:
            GroupInheritance.objects.create(
                child=group,
                parent=parent_map[link["parent_id"]],
                contexts=link["contexts"],
                context_hash=link["context_hash"],
                expires_at=link["expires_at"],
                created_by=operator,
            )
        for item in normalized_nodes:
            GroupPermissionNode.objects.update_or_create(
                group=group,
                node=item["node"],
                context_hash=compute_context_hash(item["contexts"]),
                defaults={
                    "value": item["value"],
                    "contexts": item["contexts"],
                    "expires_at": item["expires_at"],
                    "remark": item["remark"],
                    "created_by": operator,
                },
            )
        _assert_group_within_ceiling(operator, group.id)
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(
                operator,
                "创建权限组",
                "用户权限管理",
                f"key={group.key}, name={group.name}, weight={group.weight}, nodes={len(normalized_nodes)}",
            )
        )
    return group


def update_group_meta(
    operator,
    group_id: int,
    *,
    name: str | None = None,
    description: str | None = None,
    weight: int | None = None,
    badge_color: str | None = None,
    disable: bool | None = None,
    expected_updated_at: Any = None,
    expected_revision: int | None = None,
    _skip_ceiling_check: bool = False,
    _version_checked: bool = False,
    _bump_revision: bool = True,
    _skip_precheck: bool = False,
    _skip_graph_lock: bool = False,
) -> PermissionGroup:
    """原子更新权限组元数据，并在事务锁内校验版本锁与操作者天花板。

    Args:
        operator: 执行更新的操作者用户。
        group_id: 目标权限组 ID。
        name: 可选新唯一显示名称。
        description: 可选新描述。
        weight: 可选新权重（内置组忽略此修改）。
        badge_color: 可选新徽章颜色标记。
        disable: 可选新禁用状态。
        expected_updated_at: 可选乐观锁时间戳。
        expected_revision: 可选乐观锁整型修订号。
        _skip_ceiling_check: 内部参数，供 ``save_group_bundle`` 批处理延后校验。
        _version_checked: 内部参数，表示已完成版本校验。
        _bump_revision: 内部参数，控制是否递增修订号。
        _skip_precheck: 内部参数，表示已完成操作者前置校验。
        _skip_graph_lock: 内部参数，表示已持有继承图锁。

    Returns:
        更新后的 ``PermissionGroup`` 实例。

    Raises:
        PermissionServiceError: 校验、内置保护、版本冲突或防提权检查失败时抛出。
    """
    with transaction.atomic():
        if not _skip_graph_lock:
            _acquire_inheritance_graph_lock()
        locked = PermissionGroup.objects.select_for_update().filter(id=group_id).first()
        if locked is None:
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "权限组不存在", code="NOT_FOUND", http_status=404)
        if locked.key == SUPER_ADMIN_GROUP_KEY:
            raise PermissionServiceError(MSG_PERM_CANNOT_EDIT_BUILTIN, "内置超级管理员组不允许修改", code="BUILTIN_IMMUTABLE", http_status=403)
        if not _version_checked:
            _check_expected_version(
                locked,
                expected_revision=expected_revision,
                expected_updated_at=expected_updated_at,
            )

        is_super = authz.is_superuser(operator)
        if not is_super and not _skip_precheck:
            if locked.builtin:
                raise PermissionServiceError(MSG_PERM_CANNOT_EDIT_BUILTIN, "非超管无法修改内置权限组", code="BUILTIN_IMMUTABLE", http_status=403)
            if role_exceeds_operator(operator, locked.id):
                raise PermissionServiceError(MSG_PERM_SUPER_EDIT_DENIED, "无法修改权重或权限高于自身的权限组", code="PERMISSION_ESCALATION_DENIED", http_status=403)
            if operator_inherits_group(operator, locked.id):
                raise PermissionServiceError(MSG_PERM_SUPER_EDIT_DENIED, "无法修改自身所属或继承链上的权限组", code="PERMISSION_ESCALATION_DENIED", http_status=403)
            if weight is not None and group_weight_exceeds_operator(operator, weight):
                raise PermissionServiceError(MSG_PERM_WEIGHT_EXCEEDED, "无法将组权重调整至高于或等于自身权重", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        if disable is not None and bool(disable) != locked.disable:
            if locked.builtin:
                raise PermissionServiceError(MSG_PERM_CANNOT_DISABLE_BUILTIN, "无法禁用内置权限组")
            if operator_inherits_group(operator, locked.id):
                raise PermissionServiceError(MSG_PERM_CANNOT_DISABLE_OWN, "无法禁用自身所在的权限组")

        if name is not None:
            clean_name = str(name).strip()
            if clean_name and clean_name != locked.name:
                if PermissionGroup.objects.filter(name__iexact=clean_name).exclude(id=locked.id).exists():
                    raise PermissionServiceError(MSG_PERM_GROUP_EXISTS, "权限组名称已存在", code="GROUP_EXISTS")
                locked.name = clean_name
        if description is not None:
            locked.description = str(description).strip()[:500]
        if weight is not None and not locked.builtin:
            locked.weight = int(weight)
        if badge_color is not None:
            locked.badge_color = str(badge_color).strip()[:32]
        if disable is not None:
            locked.disable = bool(disable)
        if _bump_revision:
            locked.revision = int(getattr(locked, "revision", 1) or 1) + 1

        locked.save()
        if not _skip_ceiling_check:
            _assert_group_within_ceiling(operator, locked.id)
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(
                operator,
                "更新权限组",
                "用户权限管理",
                f"group={locked.key}(id={locked.id}), weight={locked.weight}, disable={locked.disable}",
            )
        )
    return locked


def save_group_bundle(
    operator,
    group_id: int,
    *,
    name: str | None = None,
    description: str | None = None,
    weight: int | None = None,
    badge_color: str | None = None,
    disable: bool | None = None,
    parents: Sequence[Mapping[str, Any]] | None = None,
    nodes: Sequence[Mapping[str, Any]] | None = None,
    expected_updated_at: Any = None,
    expected_revision: int | None = None,
) -> dict[str, Any]:
    """在单个事务内原子更新权限组元数据、继承关系与节点集合。

    缺省的子项保持原状；先按统一图锁→组锁顺序串行化，全部写入完成后再对最终拟议状态做防提权校验并递增修订号。

    Args:
        operator: 操作者用户。
        group_id: 目标权限组 ID。
        name: 新名称。
        description: 新描述。
        weight: 新权重。
        badge_color: 新标记色。
        disable: 新禁用状态。
        parents: 全量继承关系；``None`` 表示不修改。
        nodes: 全量节点集合；``None`` 表示不修改。
        expected_updated_at: 乐观锁时间戳。
        expected_revision: 乐观锁整型修订号。

    Returns:
        更新后的权限组详情字典。

    Raises:
        PermissionServiceError: 校验、内置保护、版本冲突或防提权检查失败时抛出。
    """
    with transaction.atomic():
        _acquire_inheritance_graph_lock()
        group = PermissionGroup.objects.select_for_update().filter(id=group_id).first()
        if group is None:
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "权限组不存在", code="NOT_FOUND", http_status=404)
        if group.key == SUPER_ADMIN_GROUP_KEY:
            raise PermissionServiceError(MSG_PERM_CANNOT_EDIT_BUILTIN, "内置超级管理员组不允许修改", code="BUILTIN_IMMUTABLE", http_status=403)
        if not authz.is_superuser(operator):
            if group.builtin:
                raise PermissionServiceError(MSG_PERM_CANNOT_EDIT_BUILTIN, "非超管无法修改内置权限组", code="BUILTIN_IMMUTABLE", http_status=403)
            if role_exceeds_operator(operator, group.id):
                raise PermissionServiceError(MSG_PERM_SUPER_EDIT_DENIED, "无法修改权重或权限高于自身的权限组", code="PERMISSION_ESCALATION_DENIED", http_status=403)
            if operator_inherits_group(operator, group.id):
                raise PermissionServiceError(MSG_PERM_SUPER_EDIT_DENIED, "无法修改自身所属或继承链上的权限组", code="PERMISSION_ESCALATION_DENIED", http_status=403)
            if weight is not None and group_weight_exceeds_operator(operator, weight):
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "无法将权限组权重设至不低于自身最高权重", code="PERMISSION_ESCALATION_DENIED", http_status=403)
        _check_expected_version(
            group,
            expected_revision=expected_revision,
            expected_updated_at=expected_updated_at,
        )
        if name is not None or description is not None or weight is not None or badge_color is not None or disable is not None:
            update_group_meta(
                operator,
                group_id,
                name=name,
                description=description,
                weight=weight,
                badge_color=badge_color,
                disable=disable,
                _skip_ceiling_check=True,
                _version_checked=True,
                _bump_revision=False,
                _skip_precheck=True,
                _skip_graph_lock=True,
            )
        if parents is not None:
            update_group_parents(
                operator,
                group_id,
                parents,
                _skip_ceiling_check=True,
                _version_checked=True,
                _bump_revision=False,
                _skip_graph_lock=True,
                _skip_precheck=True,
            )
        if nodes is not None:
            replace_or_patch_group_nodes(
                operator,
                group_id,
                upsert=nodes,
                replace_all=True,
                _skip_ceiling_check=True,
                _version_checked=True,
                _bump_revision=False,
                _skip_precheck=True,
                _skip_graph_lock=True,
            )
        _bump_group_revision(group_id)
        _assert_group_within_ceiling(operator, group_id)
    return get_group_detail(group_id)


def replace_or_patch_group_nodes(
    operator,
    group_id: int,
    *,
    upsert: Sequence[Mapping[str, Any]] = (),
    remove: Sequence[Mapping[str, Any]] = (),
    replace_all: bool = False,
    expected_updated_at: Any = None,
    expected_revision: int | None = None,
    _skip_ceiling_check: bool = False,
    _version_checked: bool = False,
    _bump_revision: bool = True,
    _skip_precheck: bool = False,
    _skip_graph_lock: bool = False,
) -> PermissionGroup:
    """原子增删权限组节点，并在事务锁内校验权限与最终节点集合未超出操作者天花板。

    Args:
        operator: 执行更新的操作者用户。
        group_id: 目标权限组 ID。
        upsert: 待新增或更新的节点条目序列。
        remove: 当 ``replace_all`` 为 False 时待删除的节点条目序列。
        replace_all: 为 True 时先清空现有节点再写入 ``upsert``。
        expected_updated_at: 可选乐观锁时间戳。
        expected_revision: 可选乐观锁整型修订号。
        _skip_ceiling_check: 内部参数，供 ``save_group_bundle`` 批处理延后校验。
        _version_checked: 内部参数，表示已完成版本校验。
        _bump_revision: 内部参数，控制是否递增修订号。
        _skip_precheck: 内部参数，表示已完成操作者前置校验。
        _skip_graph_lock: 内部参数，表示已持有继承图锁。

    Returns:
        更新后的 ``PermissionGroup`` 实例。

    Raises:
        PermissionServiceError: 校验、内置保护、版本冲突或防提权检查失败时抛出。
    """
    with transaction.atomic():
        if not _skip_graph_lock:
            _acquire_inheritance_graph_lock()
        locked = PermissionGroup.objects.select_for_update().filter(id=group_id).first()
        if locked is None:
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "权限组不存在", code="NOT_FOUND", http_status=404)
        if locked.key == SUPER_ADMIN_GROUP_KEY:
            raise PermissionServiceError(MSG_PERM_CANNOT_EDIT_BUILTIN, "内置超级管理员组不允许修改节点", code="BUILTIN_IMMUTABLE", http_status=403)
        if not _version_checked:
            _check_expected_version(
                locked,
                expected_revision=expected_revision,
                expected_updated_at=expected_updated_at,
            )
        if not authz.is_superuser(operator) and not _skip_precheck:
            if locked.builtin:
                raise PermissionServiceError(MSG_PERM_CANNOT_EDIT_BUILTIN, "非超管无法修改内置权限组节点", code="BUILTIN_IMMUTABLE", http_status=403)
            if role_exceeds_operator(operator, locked.id) or operator_inherits_group(operator, locked.id):
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "无权修改该权限组节点", code="PERMISSION_ESCALATION_DENIED", http_status=403)
        existing_expiries = {
            (item.node, item.context_hash): item.expires_at
            for item in GroupPermissionNode.objects.filter(group=locked)
        }
        normalized_upsert = _validate_node_entries(upsert, existing_expiries=existing_expiries)
        if normalized_upsert and nodes_exceed_operator(operator, normalized_upsert):
            raise PermissionServiceError(MSG_PERM_WILDCARD_ESCALATION, "待授予的权限节点超出操作者权限范围", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        if replace_all:
            GroupPermissionNode.objects.filter(group=locked).delete()
        else:
            for item in remove:
                node_id = item.get("id")
                if node_id:
                    GroupPermissionNode.objects.filter(group=locked, id=node_id).delete()
                else:
                    node_str = str(item.get("node") or "").strip()
                    ctx_hash = compute_context_hash(item.get("contexts") if isinstance(item.get("contexts"), Mapping) else {})
                    if node_str:
                        GroupPermissionNode.objects.filter(group=locked, node=node_str, context_hash=ctx_hash).delete()

        for item in normalized_upsert:
            GroupPermissionNode.objects.update_or_create(
                group=locked,
                node=item["node"],
                context_hash=compute_context_hash(item["contexts"]),
                defaults={
                    "value": item["value"],
                    "contexts": item["contexts"],
                    "expires_at": item["expires_at"],
                    "remark": item["remark"],
                    "created_by": operator,
                },
            )

        if _bump_revision:
            _bump_group_revision(locked.id)
        if not _skip_ceiling_check:
            _assert_group_within_ceiling(operator, locked.id)
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(
                operator,
                "更新权限组节点",
                "用户权限管理",
                f"group={locked.key}, replace={replace_all}, upsert={len(normalized_upsert)}, remove={len(remove)}",
            )
        )
    return locked


def update_group_parents(
    operator,
    group_id: int,
    parents: Sequence[Mapping[str, Any]],
    *,
    expected_updated_at: Any = None,
    expected_revision: int | None = None,
    _skip_ceiling_check: bool = False,
    _version_checked: bool = False,
    _bump_revision: bool = True,
    _skip_graph_lock: bool = False,
    _skip_precheck: bool = False,
) -> PermissionGroup:
    """原子替换权限组继承关系。

    先取继承图锁再按 id 顺序加行锁，并在锁内校验权限、存在性、重复边、环与天花板。

    Args:
        operator: 执行更新的操作者用户。
        group_id: 目标子权限组 ID。
        parents: 替换后的父级继承关系映射序列。
        expected_updated_at: 可选乐观锁时间戳。
        expected_revision: 可选乐观锁整型修订号。
        _skip_ceiling_check: 内部参数，供 ``save_group_bundle`` 批处理延后校验。
        _version_checked: 内部参数，表示已完成版本校验。
        _bump_revision: 内部参数，控制是否递增修订号。
        _skip_graph_lock: 内部参数，表示已持有继承图锁。
        _skip_precheck: 内部参数，表示已完成操作者前置校验。

    Returns:
        更新后的 ``PermissionGroup`` 实例。

    Raises:
        PermissionServiceError: 校验、存在性、环检测或防提权检查失败时抛出。
    """
    static_entries: list[dict[str, Any]] = []
    seen_parent_edges: set[tuple[int, str]] = set()
    parent_ids: set[int] = set()
    for entry in parents:
        pid = int(entry.get("parentId") or entry.get("parent_id") or 0)
        if pid <= 0:
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "父组 ID 无效")
        if pid == int(group_id):
            raise PermissionServiceError(MSG_PERM_INHERITANCE_SELF, "权限组不能继承自身", code="INHERITANCE_SELF")
        try:
            ctx = validate_contexts(entry.get("contexts"))
        except InvalidPermissionContextError as exc:
            raise PermissionServiceError(MSG_PERM_CONTEXT_INVALID, str(exc), code="INVALID_CONTEXT") from exc
        chash = compute_context_hash(ctx)
        if (pid, chash) in seen_parent_edges:
            raise PermissionServiceError(
                MSG_PERM_CONTEXT_INVALID,
                "同一请求中包含重复的父组与上下文继承关系",
                code="DUPLICATE_ENTRY",
            )
        seen_parent_edges.add((pid, chash))
        parent_ids.add(pid)
        static_entries.append(
            {
                "parent_id": pid,
                "contexts": ctx,
                "context_hash": chash,
                "raw_expiry": entry.get("expiresAt") or entry.get("expires_at"),
            }
        )

    now = timezone.now()
    with transaction.atomic():
        if not _skip_graph_lock:
            _acquire_inheritance_graph_lock()
        lock_ids = sorted({int(group_id), *parent_ids})
        locked_rows = {
            row.id: row
            for row in PermissionGroup.objects.select_for_update().filter(id__in=lock_ids).order_by("id")
        }
        locked = locked_rows.get(int(group_id))
        if locked is None:
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "权限组不存在", code="NOT_FOUND", http_status=404)
        if locked.key == SUPER_ADMIN_GROUP_KEY:
            raise PermissionServiceError(MSG_PERM_CANNOT_EDIT_BUILTIN, "内置超级管理员组不允许修改继承关系", code="BUILTIN_IMMUTABLE", http_status=403)
        if not _version_checked:
            _check_expected_version(
                locked,
                expected_revision=expected_revision,
                expected_updated_at=expected_updated_at,
            )
        missing_parents = [pid for pid in sorted(parent_ids) if pid not in locked_rows]
        if missing_parents:
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "指定的父组不存在", code="NOT_FOUND", http_status=404)

        if not authz.is_superuser(operator) and not _skip_precheck:
            if locked.builtin:
                raise PermissionServiceError(MSG_PERM_CANNOT_EDIT_BUILTIN, "非超管无法修改内置权限组继承关系", code="BUILTIN_IMMUTABLE", http_status=403)
            if role_exceeds_operator(operator, locked.id) or operator_inherits_group(operator, locked.id):
                raise PermissionServiceError(MSG_PERM_SUPER_EDIT_DENIED, "无权修改该权限组继承关系", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        existing_edges = {
            (edge.parent_id, edge.context_hash): edge.expires_at
            for edge in GroupInheritance.objects.filter(child_id=locked.id)
        }
        parsed_parents: list[dict[str, Any]] = []
        active_parent_ids_to_check: set[int] = set()
        for item in static_entries:
            pid = item["parent_id"]
            chash = item["context_hash"]
            prev_exp = existing_edges.get((pid, chash))
            exp = parse_optional_expiry(item["raw_expiry"], allow_existing_dt=prev_exp)
            parsed_parents.append({"parent_id": pid, "contexts": item["contexts"], "expires_at": exp})
            # 历史已过期且原样保留的继承边不再生效，不阻断无关编辑
            if not (exp is not None and exp <= now and prev_exp is not None and exp == prev_exp):
                active_parent_ids_to_check.add(pid)

        for pid in sorted(active_parent_ids_to_check):
            assignments = [
                (p["contexts"], p["expires_at"])
                for p in parsed_parents
                if p["parent_id"] == pid and not (p["expires_at"] is not None and p["expires_at"] <= now)
            ]
            if role_exceeds_operator(operator, pid, assignments=assignments):
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "无法继承权重或权限超出自身的父组", code="PERMISSION_ESCALATION_DENIED", http_status=403)
        if _detect_inheritance_cycle(locked.id, parent_ids):
            raise PermissionServiceError(MSG_PERM_INHERITANCE_CYCLE, "继承关系存在循环依赖，已拒绝保存", code="INHERITANCE_CYCLE")
        GroupInheritance.objects.filter(child=locked).delete()
        for entry in parsed_parents:
            GroupInheritance.objects.update_or_create(
                child=locked,
                parent_id=entry["parent_id"],
                context_hash=compute_context_hash(entry["contexts"]),
                defaults={
                    "contexts": entry["contexts"],
                    "expires_at": entry["expires_at"],
                    "created_by": operator,
                },
            )
        if _bump_revision:
            _bump_group_revision(locked.id)
        if not _skip_ceiling_check:
            _assert_group_within_ceiling(operator, locked.id)
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(
                operator,
                "更新权限组继承关系",
                "用户权限管理",
                f"group={locked.key}, parents={sorted(parent_ids)}",
            )
        )
    return locked


def delete_group(operator, group_id: int) -> None:
    """在继承图锁保护下删除未被引用的自定义权限组。

    Args:
        operator: 执行删除的操作者用户。
        group_id: 目标权限组 ID。

    Raises:
        PermissionServiceError: 权限组不存在、为内置组、超出操作者天花板或仍被引用时抛出。
    """
    with transaction.atomic():
        _acquire_inheritance_graph_lock()
        locked = PermissionGroup.objects.select_for_update().filter(id=group_id).first()
        if locked is None:
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "权限组不存在", code="NOT_FOUND", http_status=404)
        if locked.builtin or locked.key == SUPER_ADMIN_GROUP_KEY:
            raise PermissionServiceError(MSG_PERM_CANNOT_DELETE_BUILTIN, "不允许删除内置权限组", code="BUILTIN_IMMUTABLE")
        if not authz.is_superuser(operator) and (role_exceeds_operator(operator, locked.id) or operator_inherits_group(operator, locked.id)):
            raise PermissionServiceError(MSG_PERM_SUPER_DELETE_DENIED, "无权删除高于或等于自身权限的组", code="PERMISSION_ESCALATION_DENIED", http_status=403)
        if UserGroupMembership.objects.filter(group=locked).exists():
            raise PermissionServiceError(MSG_PERM_GROUP_IN_USE, "当前权限组仍有成员使用，无法删除", code="GROUP_IN_USE")
        if GroupInheritance.objects.filter(parent=locked).exists():
            raise PermissionServiceError(MSG_PERM_GROUP_IN_USE, "当前权限组被其他组继承，无法删除", code="GROUP_IN_USE")

        group_name = locked.name
        group_key = locked.key
        locked.delete()
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(
                operator,
                "删除权限组",
                "用户权限管理",
                f"{group_name}({group_key})",
            )
        )


def get_inheritance_graph() -> dict[str, Any]:
    """返回全部权限组与继承关系，用于 DAG 可视化。

    Returns:
        包含 ``nodes`` 与 ``edges`` 列表的字典。
    """
    groups = list(PermissionGroup.objects.all().order_by("-weight", "id"))
    links = list(GroupInheritance.objects.select_related("child", "parent").all())
    return {
        "nodes": [
            {
                "id": g.id,
                "key": g.key,
                "name": g.name,
                "nameKey": g.name_key,
                "weight": g.weight,
                "badgeColor": g.badge_color,
                "builtin": g.builtin,
                "disable": g.disable,
            }
            for g in groups
        ],
        "edges": [
            {
                "id": link.id,
                "childId": link.child_id,
                "parentId": link.parent_id,
                "contexts": link.contexts or {},
                "expiresAt": link.expires_at,
            }
            for link in links
        ],
    }


def _validate_node_entries(
    entries: Sequence[Mapping[str, Any]],
    *,
    existing_expiries: Mapping[tuple[str, str], datetime | None] | None = None,
) -> list[dict[str, Any]]:
    """校验并归一化待写入的节点条目。

    Args:
        entries: 原始节点条目序列。
        existing_expiries: 现有 ``(node, context_hash) -> expires_at`` 映射，用于放行未修改的历史过期时间。

    Returns:
        归一化后的节点条目字典列表。

    Raises:
        PermissionServiceError: 节点模式、上下文、重复键或过期时间非法时抛出。
    """
    normalized: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    for raw in entries:
        try:
            node = validate_node_pattern(str(raw.get("node") or ""))
        except InvalidPermissionNodeError as exc:
            raise PermissionServiceError(MSG_PERM_NODE_INVALID, str(exc), code="INVALID_NODE") from exc
        try:
            ctx = validate_contexts(raw.get("contexts"))
        except InvalidPermissionContextError as exc:
            raise PermissionServiceError(MSG_PERM_CONTEXT_INVALID, str(exc), code="INVALID_CONTEXT") from exc
        ctx_hash = compute_context_hash(ctx)
        if (node, ctx_hash) in seen_keys:
            raise PermissionServiceError(
                MSG_PERM_NODE_INVALID,
                f"同一请求中包含重复的节点与上下文规则: {node}",
                code="DUPLICATE_ENTRY",
            )
        seen_keys.add((node, ctx_hash))
        existing_dt = None
        if existing_expiries:
            existing_dt = existing_expiries.get((node, ctx_hash))
        exp = parse_optional_expiry(
            raw.get("expiresAt") or raw.get("expires_at"),
            allow_existing_dt=existing_dt,
        )
        normalized.append(
            {
                "node": node,
                "value": bool(raw.get("value", True)),
                "contexts": ctx,
                "expires_at": exp,
                "remark": str(raw.get("remark") or "").strip()[:255],
            }
        )
    return normalized
