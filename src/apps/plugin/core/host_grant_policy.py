"""独立宿主管理员审查的精确授权配置与原子导入。"""
from dataclasses import dataclass
import hashlib
import json
import re
from uuid import UUID

MAX_POLICY_BYTES = 65536
MAX_GRANTS = 512
_HEX = re.compile(r"[0-9a-f]{64}")
_OWNER = re.compile(r"[A-Za-z0-9_-]{1,100}")
_TASK = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}")
_LITERAL = re.compile(r"[A-Za-z0-9_-]+")
_UUID_COMPONENT = re.compile(r"<uuid:[A-Za-z_][A-Za-z0-9_]*>")
_PERMISSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,179}")
_FIELDS = {
    "queue": ("owner_plugin_id", "kind", "queue", "task_type", "job_id"),
    "source": ("owner_plugin_id", "operation"),
    "route": ("owner_plugin_id", "route_path", "permission"),
    "package": ("owner_plugin_id",),
}

class InvalidHostPolicy(ValueError):
    """宿主授权策略内容非法或收据校验失败时抛出的异常。"""

    pass

@dataclass(frozen=True)
class HostGrant:
    """单条宿主授权的规范化表示：授权类别与有序字段值对。"""

    category: str
    values: tuple[tuple[str, str], ...]

    def fields(self):
        """返回字段名到字段值的字典。"""
        return dict(self.values)

    def uniqueness_key(self):
        """返回用于去重与冲突检测的唯一性键。"""
        fields = self.fields()
        if self.category == "queue":
            return self.category, fields["owner_plugin_id"], fields["kind"], fields["job_id"], fields["task_type"]
        return (self.category,) + tuple(value for _, value in self.values)

@dataclass(frozen=True)
class HostGrantPolicy:
    """一次审批通过的宿主授权策略：安装身份、发布摘要与授权集合。"""

    installation_id: str
    release_sha256: str
    policy_sha256: str
    grants: tuple[HostGrant, ...]

def _exact_dict(value, expected, label):
    """校验取值为字典且键集合与期望完全一致，否则拒绝。"""
    if type(value) is not dict or set(value) != set(expected):
        raise InvalidHostPolicy(f"Invalid {label} fields")

def _unique_pairs(pairs):
    """JSON 键值对解析钩子：拒绝重复键并保持原始顺序。"""
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidHostPolicy("Duplicate JSON key")
        result[key] = value
    return result

def _reject_constant(_):
    """JSON 解析钩子：拒绝 NaN/Infinity 等非标准常量。"""
    raise InvalidHostPolicy("Unsupported JSON constant")

def _validate_grant(category, row, reserved_queues):
    """校验单条授权行的字段集合与取值约束，并构造 HostGrant。"""
    fields = _FIELDS[category]
    _exact_dict(row, fields, "grant")
    if any(type(value) is not str for value in row.values()):
        raise InvalidHostPolicy("All grant fields must be strings")
    owner = row["owner_plugin_id"]
    if _OWNER.fullmatch(owner) is None:
        raise InvalidHostPolicy("Invalid exact owner")
    if category == "queue":
        if row["queue"] not in reserved_queues:
            raise InvalidHostPolicy("Queue is not an existing host-reserved lane")
        if row["kind"] not in ("worker", "scheduler") or _TASK.fullmatch(row["task_type"]) is None:
            raise InvalidHostPolicy("Invalid queue allocation")
        if row["kind"] == "worker":
            if row["job_id"] != "":
                raise InvalidHostPolicy("Worker must not declare scheduler identity")
        elif _TASK.fullmatch(row["job_id"]) is None:
            raise InvalidHostPolicy("Scheduler must declare an exact job identity")
    elif category == "source":
        if row["operation"] not in ("edit_text", "add_files"):
            raise InvalidHostPolicy("Invalid exact Git operation")
    elif category == "route":
        path = row["route_path"]
        if not path or len(path) > 255:
            raise InvalidHostPolicy("Invalid route length")
        parts = path.split("/")
        if sum(_UUID_COMPONENT.fullmatch(part) is not None for part in parts) != 1 or any(
            not (_LITERAL.fullmatch(part) or _UUID_COMPONENT.fullmatch(part)) for part in parts
        ):
            raise InvalidHostPolicy("Route must contain one exact UUID component and literal segments")
        perm = row["permission"]
        if _PERMISSION.fullmatch(perm) is None or not perm.startswith(f"plugin.{owner}.") or not perm[len(f"plugin.{owner}."):]:
            raise InvalidHostPolicy("Permission must be exact and owner-scoped")
    return HostGrant(category, tuple((key, row[key]) for key in fields))

def parse_host_grants(raw, *, expected_policy_sha256, expected_release_sha256, reserved_queues):
    """校验经管理员审批的精确策略字节、API 版本与发布身份。

    本解析器只验证内容合法性，不认证操作者身份，也不写入数据库授权。

    Args:
        raw: 待校验的策略原始字节。
        expected_policy_sha256: 审批通过的策略 SHA-256 摘要。
        expected_release_sha256: 审批绑定的发布 SHA-256 摘要。
        reserved_queues: 宿主预留的专用队列集合。

    Returns:
        校验通过的 HostGrantPolicy 冻结对象。

    Raises:
        InvalidHostPolicy: 字节长度、摘要、JSON 结构、安装身份或授权内容非法。
    """
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_POLICY_BYTES:
        raise InvalidHostPolicy("Invalid policy byte length")
    for value in (expected_policy_sha256, expected_release_sha256):
        if type(value) is not str or _HEX.fullmatch(value) is None:
            raise InvalidHostPolicy("Invalid externally reviewed digest")
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_policy_sha256:
        raise InvalidHostPolicy("Policy digest differs from review")
    try:
        data = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InvalidHostPolicy("Invalid policy JSON") from exc
    _exact_dict(data, ("schema", "installation_id", "release_sha256", "grants"), "policy")
    if type(data["schema"]) is not int or data["schema"] != 1:
        raise InvalidHostPolicy("Unsupported host policy schema")
    if data["release_sha256"] != expected_release_sha256:
        raise InvalidHostPolicy("Policy review is bound to another release")
    installation_id = data["installation_id"]
    try:
        if type(installation_id) is not str or str(UUID(installation_id)) != installation_id or UUID(installation_id).int == 0:
            raise ValueError("Noncanonical installation identity")
    except (ValueError, TypeError, AttributeError) as exc:
        raise InvalidHostPolicy("Invalid installation identity") from exc
    groups = data["grants"]
    _exact_dict(groups, _FIELDS, "grant categories")
    if any(type(v) is not list for v in groups.values()):
        raise InvalidHostPolicy("Each category must be an array")
    if sum(map(len, groups.values())) > MAX_GRANTS:
        raise InvalidHostPolicy("Too many grants")
    parsed = tuple(_validate_grant(kind, row, reserved_queues) for kind in _FIELDS for row in groups[kind])
    keys = [grant.uniqueness_key() for grant in parsed]
    if len(set(keys)) != len(keys):
        raise InvalidHostPolicy("Duplicate or conflicting grant identity")
    return HostGrantPolicy(installation_id, expected_release_sha256, actual, parsed)

from django.db import transaction

@dataclass(frozen=True)
class ImportResult:
    """宿主授权导入结果：是否新应用、策略摘要与新建授权条数。"""

    applied: bool
    digest: str
    created_grants: int

def _apply_host_grants(raw, *, expected_policy_sha256, expected_release_sha256, reserved_queues, receipt_model, grant_models, using="default"):
    """仅在宿主管理员审批不可变策略摘要之后使用。

    策略收据与授权条目在同一事务内提交。重复应用同一收据为幂等空操作，
    即使操作者事后撤销了其中部分原始授权也是如此。同一安装身份对应
    不同字节内容时视为显式冲突并拒绝。

    Args:
        raw: 待导入的策略原始字节。
        expected_policy_sha256: 审批通过的策略 SHA-256 摘要。
        expected_release_sha256: 审批绑定的发布 SHA-256 摘要。
        reserved_queues: 宿主预留的专用队列集合。
        receipt_model: 安装收据模型。
        grant_models: 授权类别到授权模型的映射。
        using: 数据库别名。

    Returns:
        ImportResult，含是否新应用、策略摘要与新建授权条数。

    Raises:
        InvalidHostPolicy: 策略内容非法或与既有收据冲突。
    """
    policy = parse_host_grants(raw, expected_policy_sha256=expected_policy_sha256,
        expected_release_sha256=expected_release_sha256, reserved_queues=reserved_queues)
    if set(grant_models) != {"queue","source","route","package"}:
        raise ValueError("Incomplete host grant model map")
    with transaction.atomic(using=using):
        receipt, fresh = receipt_model.objects.using(using).get_or_create(
            installation_id=policy.installation_id,
            defaults={"policy_sha256":policy.policy_sha256,"release_sha256":policy.release_sha256})
        if receipt.policy_sha256 != policy.policy_sha256 or receipt.release_sha256 != policy.release_sha256:
            raise InvalidHostPolicy("Installation identity already used for a different reviewed policy")
        if not fresh:
            return ImportResult(False, policy.policy_sha256, 0)
        count = 0
        for grant in policy.grants:
            model=grant_models[grant.category]
            fields=grant.fields()
            lookup=fields.copy()
            defaults={}
            if grant.category=="queue":
                defaults["queue"]=lookup.pop("queue")
            row, created = model.objects.using(using).get_or_create(**lookup,defaults=defaults)
            if grant.category == "queue" and row.queue != fields["queue"]:
                raise InvalidHostPolicy("Reviewed grant conflicts with an existing exact allocation")
            count += int(created)
        return ImportResult(True,policy.policy_sha256,count)


def apply_policy(raw: bytes, *, expected_policy_sha256: str, expected_release_sha256: str, using: str = "default") -> ImportResult:
    """仅宿主管理命令调用：先验证审批摘要，再原子分配；不由插件调用。"""
    from src.apps.plugin.core.dedicated_queue import DEDICATED_LANES
    from src.apps.plugin.models import (
        PluginHostGrantInstallation, PluginDedicatedQueueGrant, PluginSourceMutationGrant,
        PluginRouteExecutionGrant, PluginRuntimePackageGrant,
    )
    return _apply_host_grants(
        raw, expected_policy_sha256=expected_policy_sha256, expected_release_sha256=expected_release_sha256,
        reserved_queues=DEDICATED_LANES, receipt_model=PluginHostGrantInstallation,
        grant_models={"queue": PluginDedicatedQueueGrant, "source": PluginSourceMutationGrant,
                      "route": PluginRouteExecutionGrant, "package": PluginRuntimePackageGrant},
        using=using,
    )


def assert_policy_installed(*, installation_id: str, expected_policy_sha256: str, expected_release_sha256: str,
                            using: str = "default") -> None:
    """部署前核对独立授权收据；不复活已撤销的授权。"""
    from src.apps.plugin.models import PluginHostGrantInstallation
    try:
        if str(UUID(installation_id)) != installation_id or UUID(installation_id).int == 0:
            raise ValueError("Invalid installation identity")
        if not _HEX.fullmatch(expected_policy_sha256) or not _HEX.fullmatch(expected_release_sha256):
            raise ValueError("Invalid policy digest")
        installed = PluginHostGrantInstallation.objects.using(using).filter(
            installation_id=installation_id, policy_sha256=expected_policy_sha256,
            release_sha256=expected_release_sha256,
        ).exists()
    except (ValueError, TypeError) as exc:
        raise InvalidHostPolicy("Invalid installation assertion") from exc
    if not installed:
        raise InvalidHostPolicy("Required host policy receipt missing")

def assert_deployment_policy_from_environment() -> None:
    """核对协同部署所需的已审批授权收据；本函数绝不执行安装。

    需要特权宿主授权分配的新部署必须为每个服务设置必需标记与三个
    经审批的标识；未配置的部署保持安全的空授权默认值。

    Raises:
        InvalidHostPolicy: 已声明必需但标识不完整，或授权收据缺失。
    """
    import os
    names = ("TENON_HOST_GRANT_POLICY_INSTALLATION_ID", "TENON_HOST_GRANT_POLICY_SHA256",
             "TENON_HOST_GRANT_POLICY_RELEASE_SHA256")
    values = tuple(os.environ.get(name, "") for name in names)
    required = os.environ.get("TENON_HOST_GRANT_POLICY_REQUIRED", "") == "1"
    if not required and not any(values):
        return
    if not all(values):
        raise InvalidHostPolicy("Incomplete required host policy deployment receipt")
    assert_policy_installed(installation_id=values[0], expected_policy_sha256=values[1],
                            expected_release_sha256=values[2])
