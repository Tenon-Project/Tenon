"""插件网关持久化仓储原语：规范化校验、路径前缀冲突、修订计数器与幂等去重。"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import unquote
import uuid

from django.conf import settings
from django.core.cache import cache
from django.db import IntegrityError, connection, transaction
from django.db.models import F
from django.utils import timezone

from src.apps.plugin.models import (
    GatewayEntryClaim,
    GatewayMutation,
    GatewayNamespace,
    GatewayRevision,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginValidationError,
)
from src.util.cache_keys import (
    CACHE_PREFIX_GATEWAY_INSTANCE,
    CACHE_PREFIX_GW_SVC_ACK,
    CACHE_PREFIX_GW_SVC_BOOT,
)


_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_RESERVED_PANEL_PREFIXES: tuple[str, ...] = (
    "/api",
    "/ws",
    "/internal",
    "/_internal",
    "/_gateway",
    "/healthz",
    "/login",
    "/install",
    "/gateway",
    "/pip",
    "/.well-known",
)
MUTATION_RETENTION_HOURS = 24
STATIC_RESOURCE_PREFIX = "__static__:"
_SQLITE_WRITE_LOCK = threading.RLock()


def normalize_host_ascii(raw_host: str) -> str:
    """将域名规范化为小写 ASCII（IDNA 编码）并去除结尾点号。

    Args:
        raw_host: 原始主机名输入。

    Returns:
        规范化后的小写 ASCII 主机名。

    Raises:
        PluginValidationError: 主机名为空、含端口/路径/协议、超长或标签非法时抛出。
    """
    if type(raw_host) is not str:
        raise PluginValidationError("主机名必须是字符串")
    candidate = raw_host.strip()
    if not candidate:
        raise PluginValidationError("主机名不能为空")
    if "://" in candidate or "/" in candidate or ":" in candidate or "?" in candidate or "#" in candidate:
        raise PluginValidationError(f"主机名不能包含协议、端口或路径: {raw_host!r}")
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate:
        raise PluginValidationError("主机名不能为空")
    try:
        ascii_host = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise PluginValidationError(f"主机名 IDNA 编码非法: {raw_host!r}") from exc
    if len(ascii_host) > 253:
        raise PluginValidationError("主机名长度不能超过 253 字符")
    try:
        ipaddress.ip_address(ascii_host)
        return ascii_host
    except ValueError:
        pass
    labels = ascii_host.split(".")
    if any(not _HOST_LABEL_RE.fullmatch(label) for label in labels):
        raise PluginValidationError(f"主机名标签格式非法: {raw_host!r}")
    return ascii_host


def normalize_zone_ascii(raw_zone: str) -> str:
    """规范化批准的子域区后缀（如 ``apps.example.test``）。"""
    host = normalize_host_ascii(raw_zone.lstrip("."))
    if "." not in host:
        raise PluginValidationError(f"子域区至少包含两个域名标签: {raw_zone!r}")
    return host


def normalize_path_prefix(raw_path: str, *, reject_panel_reserved: bool = False) -> str:
    """规范化入口路径前缀：仅单次解码，拒绝双重编码、反斜杠、点段与保留交换路径。

    Args:
        raw_path: 原始路径前缀（如 ``"/"`` 或 ``"/plugins-svc/docs"``）。
        reject_panel_reserved: 为 True 时额外拒绝面板系统保留前缀。

    Returns:
        规范化后的路径前缀（根为 ``"/"``，非根以 ``"/"`` 开头且不带末尾斜杠）。

    Raises:
        PluginValidationError: 路径编码歧义、含点段或命中保留入口时抛出。
    """
    if type(raw_path) is not str:
        raise PluginValidationError("路径前缀必须是字符串")
    candidate = raw_path.strip()
    if not candidate or not candidate.startswith("/"):
        raise PluginValidationError("路径前缀必须以 '/' 开头")
    if "?" in candidate or "#" in candidate or "\\" in candidate or "\x00" in candidate:
        raise PluginValidationError("路径前缀包含非法字符或查询片段")
    lower_raw = candidate.lower()
    if "%2f" in lower_raw or "%5c" in lower_raw or "%00" in lower_raw or "%25" in lower_raw:
        raise PluginValidationError("路径前缀禁止编码分隔符或双重百分号编码")

    decoded = unquote(candidate)
    if "%" in decoded or "\\" in decoded or "\x00" in decoded or "//" in decoded:
        raise PluginValidationError("路径前缀存在歧义编码或连续斜杠")

    if decoded == "/":
        normalized = "/"
    else:
        trimmed = decoded.rstrip("/")
        if not trimmed:
            normalized = "/"
        else:
            segments = trimmed.split("/")[1:]
            for seg in segments:
                if not seg or seg in {".", ".."}:
                    raise PluginValidationError("路径前缀禁止空段或点路径段")
                if seg == "_gateway":
                    raise PluginValidationError("路径前缀禁止占用网关保留段 _gateway")
                if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in seg):
                    raise PluginValidationError("路径前缀包含控制字符")
            normalized = "/" + "/".join(segments)

    if len(normalized) > 512:
        raise PluginValidationError("路径前缀长度不能超过 512 字符")

    if reject_panel_reserved:
        if normalized == "/":
            raise PluginValidationError("面板同源入口禁止占用根路径 '/'")
        for reserved in _RESERVED_PANEL_PREFIXES:
            if paths_overlap_by_segment(normalized, reserved):
                raise PluginValidationError(f"路径前缀与系统保留入口冲突: {reserved}")
    return normalized


def paths_overlap_by_segment(path_a: str, path_b: str) -> bool:
    """按路径段判断两个规范化路径前缀是否相同或构成父子包含冲突。"""
    if path_a == path_b:
        return True
    if path_a == "/" or path_b == "/":
        return True
    segs_a = path_a.strip("/").split("/")
    segs_b = path_b.strip("/").split("/")
    prefix_len = min(len(segs_a), len(segs_b))
    return segs_a[:prefix_len] == segs_b[:prefix_len]


def compute_request_digest(payload: Mapping[str, object]) -> str:
    """计算幂等请求参数的稳定 SHA-256 十六进制摘要。"""
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class MutationReplay:
    """幂等命中时返回的已保存结果视图。"""

    replayed: bool
    result_ref: uuid.UUID
    result_version: int
    result_json: dict[str, object]


def find_existing_mutation(
    *,
    owner_plugin_id: str,
    operation: str,
    key: str,
    request_digest: str,
    now: datetime | None = None,
) -> MutationReplay | None:
    """查询未过期的幂等去重记录；同键异摘要立即抛出 409 冲突。"""
    current_now = now or timezone.now()
    existing = GatewayMutation.objects.filter(
        owner_plugin_id=owner_plugin_id,
        operation=operation,
        key=key,
    ).first()
    if existing is None:
        return None
    if existing.retain_until < current_now:
        existing.delete()
        return None
    if existing.request_digest != request_digest:
        raise PluginConflictError(
            "幂等请求键已绑定不同参数",
            details={"error_code": "idempotency_conflict", "operation": operation},
        )
    return MutationReplay(
        replayed=True,
        result_ref=existing.result_ref,
        result_version=int(existing.result_version),
        result_json=dict(existing.result_json),
    )


def run_idempotent_mutation(
    *,
    owner_plugin_id: str,
    operation: str,
    key: str,
    digest_payload: Mapping[str, object],
    execute_in_tx: Callable[[datetime], tuple[uuid.UUID, int, dict[str, object]]],
    on_committed: Callable[[dict[str, object]], None] | None = None,
) -> tuple[bool, dict[str, object]]:
    """在单个数据库事务中执行带保存点去重与并发防重放的网关写操作。

    Args:
        owner_plugin_id: 调用主体（插件 ID 或 ``"__admin__"``）。
        operation: 写操作标识。
        key: 调用方传入的幂等键。
        digest_payload: 参与参数摘要计算的规范化字典（不含幂等键本身）。
        execute_in_tx: 事务内实际业务逻辑，返回 ``(result_ref, result_version, result_json)``。
        on_committed: 仅当本次真正产生新提交（非重放）时注册到 ``transaction.on_commit`` 的回调。

    Returns:
        ``(replayed, result_json)`` 二元组。
    """
    request_digest = compute_request_digest(digest_payload)
    vendor_guard = _SQLITE_WRITE_LOCK if connection.vendor == "sqlite" else nullcontext()
    with vendor_guard, transaction.atomic():
        now = timezone.now()
        replay = find_existing_mutation(
            owner_plugin_id=owner_plugin_id,
            operation=operation,
            key=key,
            request_digest=request_digest,
            now=now,
        )
        if replay is not None:
            return True, replay.result_json

        placeholder_ref = uuid.uuid4()
        retain_until = now + timedelta(hours=MUTATION_RETENTION_HOURS)
        try:
            with transaction.atomic():
                mutation = GatewayMutation.objects.create(
                    owner_plugin_id=owner_plugin_id,
                    operation=operation,
                    key=key,
                    request_digest=request_digest,
                    result_ref=placeholder_ref,
                    result_version=1,
                    result_json={},
                    retain_until=retain_until,
                )
        except IntegrityError:
            replay_after_race = find_existing_mutation(
                owner_plugin_id=owner_plugin_id,
                operation=operation,
                key=key,
                request_digest=request_digest,
                now=now,
            )
            if replay_after_race is not None:
                return True, replay_after_race.result_json
            raise PluginConflictError(
                "幂等请求键并发冲突",
                details={"error_code": "idempotency_conflict", "operation": operation},
            )

        result_ref, result_version, result_json = execute_in_tx(now)
        mutation.result_ref = result_ref
        mutation.result_version = int(result_version)
        mutation.result_json = dict(result_json)
        mutation.save(update_fields=["result_ref", "result_version", "result_json", "updated_at"])

        if on_committed is not None:
            saved_copy = dict(result_json)
            transaction.on_commit(lambda: on_committed(saved_copy))
        return False, dict(result_json)


def ensure_and_lock_namespace(host_ascii: str, *, tls_binding: str = "panel_default") -> GatewayNamespace:
    """获取并在当前事务内锁定主机命名空间行，用于路径占用并发互斥。

    首条路径注册前也会先确保命名空间行存在并对该行执行 ``select_for_update``，
    避免在空查询集上加锁失效。
    """
    normalized = normalize_host_ascii(host_ascii)
    binding = tls_binding.strip() if tls_binding.strip() else "panel_default"
    ns = GatewayNamespace.objects.select_for_update().filter(host_ascii=normalized).first()
    if ns is not None:
        if not ns.enabled:
            raise PluginConflictError(
                f"入口主机命名空间已停用: {normalized}",
                details={"error_code": "namespace_disabled"},
            )
        return ns

    try:
        with transaction.atomic():
            GatewayNamespace.objects.create(
                host_ascii=normalized,
                version=1,
                enabled=True,
                tls_binding=binding,
            )
    except IntegrityError:
        pass

    ns = GatewayNamespace.objects.select_for_update().get(host_ascii=normalized)
    if not ns.enabled:
        raise PluginConflictError(
            f"入口主机命名空间已停用: {normalized}",
            details={"error_code": "namespace_disabled"},
        )
    return ns


def assert_entry_path_available(
    namespace: GatewayNamespace,
    normalized_path: str,
    *,
    exclude_route_id: uuid.UUID | None = None,
) -> None:
    """在已锁定的命名空间下检查是否存在同路径或父子路径段冲突。"""
    qs = GatewayEntryClaim.objects.filter(namespace=namespace)
    if exclude_route_id is not None:
        qs = qs.exclude(route_id=exclude_route_id)
    for existing_path in qs.values_list("normalized_path", flat=True):
        if paths_overlap_by_segment(normalized_path, str(existing_path)):
            raise PluginConflictError(
                f"入口路径前缀冲突: {namespace.host_ascii}{normalized_path} 与 {existing_path}",
                details={"error_code": "entry_conflict"},
            )


def next_committed_revision() -> int:
    """在事务末尾加锁递增单行 ``GatewayRevision`` 并返回新修订号。"""
    row = GatewayRevision.objects.select_for_update().filter(id=1).first()
    if row is None:
        try:
            with transaction.atomic():
                GatewayRevision.objects.create(id=1, current=0)
        except IntegrityError:
            pass
    updated = GatewayRevision.objects.filter(id=1).update(
        current=F("current") + 1,
        updated_at=timezone.now(),
    )
    if not updated:
        raise RuntimeError("GatewayRevision 单行计数器缺失")
    return int(GatewayRevision.objects.select_for_update().values_list("current", flat=True).get(id=1))


@dataclass(frozen=True, slots=True)
class GatewayReplicaWatermark:
    """单个 Go 网关副本的确认水位快照。"""

    gateway_id: str
    boot_id: str
    applied_revision: int
    updated_at_ms: int
    errors: tuple[str, ...] = ()


def _raw_redis_client():
    """获取底层 Redis 客户端以读取 Go 网关维护的原生键；非 Redis 缓存后端返回 None。"""
    try:
        from src.util.redis_client import get_redis_client

        return get_redis_client(write=True)
    except Exception:
        return None


def list_ready_gateway_watermarks() -> tuple[GatewayReplicaWatermark, ...]:
    """枚举当前处于有效期内的所有网关副本确认水位。"""
    registry_key = f"{CACHE_PREFIX_GW_SVC_BOOT}index"
    known_ids_raw = cache.get(registry_key)
    gateway_ids: set[str] = set()
    if isinstance(known_ids_raw, (list, tuple, set)):
        for item in known_ids_raw:
            if type(item) is str and item.strip():
                gateway_ids.add(item.strip())

    raw_redis = _raw_redis_client()
    if raw_redis is not None:
        try:
            prefix = CACHE_PREFIX_GATEWAY_INSTANCE
            for key_bytes in raw_redis.scan_iter(match=f"{prefix}*", count=50):
                key_str = key_bytes.decode("utf-8") if isinstance(key_bytes, bytes) else str(key_bytes)
                gw_id = key_str.removeprefix(prefix).strip()
                if gw_id:
                    gateway_ids.add(gw_id)
        except Exception:
            pass

    watermarks: list[GatewayReplicaWatermark] = []
    for gw_id in sorted(gateway_ids):
        boot_record = cache.get(f"{CACHE_PREFIX_GW_SVC_BOOT}{gw_id}")
        if not isinstance(boot_record, Mapping):
            continue
        boot_id = boot_record.get("boot_id")
        if type(boot_id) is not str or not boot_id:
            continue
        ack_record = cache.get(f"{CACHE_PREFIX_GW_SVC_ACK}{gw_id}:{boot_id}")
        if not isinstance(ack_record, Mapping):
            continue
        applied_rev = ack_record.get("applied_revision")
        updated_ms = ack_record.get("updated_at_ms", 0)
        raw_errors = ack_record.get("errors", ())
        if type(applied_rev) is not int or applied_rev < 0:
            continue
        errors_tuple = (
            tuple(str(e)[:256] for e in raw_errors if type(e) is str and e)
            if isinstance(raw_errors, Sequence) and not isinstance(raw_errors, str)
            else ()
        )
        watermarks.append(
            GatewayReplicaWatermark(
                gateway_id=gw_id,
                boot_id=boot_id,
                applied_revision=applied_rev,
                updated_at_ms=int(updated_ms) if type(updated_ms) is int else 0,
                errors=errors_tuple,
            )
        )
    return tuple(watermarks)


def is_node_connected_in_gateway(node_uuid: str | uuid.UUID | None) -> bool:
    """检查指定节点当前是否在任一网关持有活跃反向隧道记录或数据库在线状态。"""
    if node_uuid is None:
        return False
    normalized = str(node_uuid).strip()
    if not normalized:
        return False
    raw_redis = _raw_redis_client()
    if raw_redis is not None:
        try:
            if raw_redis.exists(f"sm:gw:route:{normalized}"):
                return True
        except Exception:
            pass
    cached_route = cache.get(f"sm:gw:route:{normalized}")
    if cached_route:
        return True
    try:
        from src.apps.node_manager.utils.node_cache import is_node_online

        return bool(is_node_online(normalized))
    except Exception:
        return False


def panel_public_address() -> tuple[str, str, int | None]:
    """推导面板对外默认协议与主机名，供同源路径路由构造展示 URL。"""
    import os
    from urllib.parse import urlparse

    public_base = (
        os.getenv("GATEWAY_PANEL_PUBLIC_URL") or os.getenv("TENON_PANEL_PUBLIC_URL")
        or os.getenv("PANEL_PUBLIC_URL") or os.getenv("S3_PUBLIC_BASE") or ""
    ).strip()
    if public_base and "://" in public_base:
        parsed = urlparse(public_base)
        scheme = parsed.scheme.lower() if parsed.scheme.lower() in {"http", "https"} else "https"
        host = (parsed.hostname or "").strip()
        if host:
            return scheme, normalize_host_ascii(host), parsed.port
    allowed_hosts = getattr_safe_settings_allowed_hosts()
    for item in allowed_hosts:
        candidate = item.strip().lstrip(".")
        if candidate and candidate != "*" and ":" not in candidate:
            try:
                return ("http" if settings.DEBUG else "https"), normalize_host_ascii(candidate), None
            except PluginValidationError:
                continue
    return ("http" if settings.DEBUG else "https"), "localhost", None


def gateway_public_origin(host_ascii: str) -> str:
    scheme, _, port = panel_public_address()
    suffix = f":{port}" if port is not None and port != {"https": 443, "http": 80}[scheme] else ""
    return f"{scheme}://{host_ascii}{suffix}"


def getattr_safe_settings_allowed_hosts() -> tuple[str, ...]:
    """不使用动态反射读取 Django settings.ALLOWED_HOSTS。"""
    try:
        raw = settings.ALLOWED_HOSTS
    except AttributeError:
        return ()
    if isinstance(raw, Sequence) and not isinstance(raw, str):
        return tuple(str(item) for item in raw if type(item) is str)
    return ()


def write_gateway_audit(
    *,
    action_id: str,
    actor: int | None,
    content: str,
    payload: dict[str, object],
) -> None:
    """将已注册的网关审计动作同步写入操作审计表（事务内调用则随事务原子提交或回滚）。"""
    from src.apps.audit.repositories.audit_repository import AuditRepository
    from src.apps.core.audit.actions import write_registered_audit

    record = write_registered_audit(
        action_id=action_id,
        actor=actor,
        content=content,
        payload=payload,
        publish=False,
    )
    AuditRepository.create_operation(record)

