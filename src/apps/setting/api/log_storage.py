"""系统设置 - 业务日志多后端存储管理接口（对应 api.md §1–15）。

安全要点：
- 读配置/健康、探测、切换配置、迁移操作分别独立授权。
- 凭证只存引用且永不回显；响应与日志不包含明文密码/token。
- 候选配置探测绑定 ``(profile_id, profile_revision, actor)`` 且有有效期。
- 切换与迁移通过锁定 ``LogRouting(id=1)`` 强互斥。
- 写接口幂等摘要排除 OTP 与一次性 Guard 回执，避免敏感令牌入摘要。
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import uuid

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone as dj_timezone
from rest_framework import serializers, status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from src.apps.core.business_logs.adapters.base import build_adapter
from src.apps.core.business_logs.migration_service import (
    LogMigrationService,
    MigrationError,
    MigrationSpec,
)
from src.apps.core.business_logs.models import LogBackendProfile, LogRouting
from src.apps.core.business_logs.routing import (
    ProfileSnapshot,
    get_routing_snapshot,
    invalidate_routing_cache,
)
from src.apps.core.business_logs.service import BusinessLogService
from src.util.cache_keys import (
    CACHE_PREFIX_BUSINESS_LOGS_PROBE,
    CACHE_TTL_BUSINESS_LOGS_PROBE,
)


CACHE_PREFIX_IDEM = "sm:business_logs:idem:"
CACHE_TTL_IDEM = 24 * 60 * 60
_PROBE_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="log-storage-probe")


def _check_idempotency(request, route_key: str, payload: dict) -> tuple[Response | None, str | None, str | None]:
    """校验可选 Idempotency-Key：同键同摘要返回缓存响应，同键不同摘要返回 409。"""
    idem_key = str(request.headers.get("Idempotency-Key") or "").strip()
    if not idem_key:
        return None, None, None
    req_hash = _idempotency_hash(payload)
    cache_key = f"{CACHE_PREFIX_IDEM}{_actor_ref(request)}:{route_key}:{idem_key}"
    existing = cache.get(cache_key)
    if isinstance(existing, dict):
        if existing.get("request_hash") != req_hash:
            return _error("IDEMPOTENCY_CONFLICT", "idempotency key reused with different payload", status.HTTP_409_CONFLICT), None, None
        return Response(existing["body"], status=int(existing["http_status"])), None, None
    return None, cache_key, req_hash


def _save_idempotency(cache_key: str | None, req_hash: str | None, response: Response) -> None:
    if not cache_key or not req_hash:
        return
    cache.set(
        cache_key,
        {"request_hash": req_hash, "body": response.data, "http_status": response.status_code},
        timeout=CACHE_TTL_IDEM,
    )


def _verify_sensitive_otp(request, data: dict) -> Response | None:
    """若当前用户已启用 2FA，则要求敏感日志存储操作通过 OTP 校验。"""
    from src.apps.auth.utils.otpUtils import verify_otp_for_request
    try:
        verified = verify_otp_for_request(request, data.get("code"), allow_trust_window=True)
    except Exception:
        return _error("OTP_UNAVAILABLE", "二次验证服务不可用", 503)
    if not verified:
        return _error("OTP_REQUIRED", "敏感日志存储操作需要 OTP 验证", 403)
    return None


def _run_probe_async(probe_id: str, snap: ProfileSnapshot, actor_ref: str) -> None:
    """在后台有界线程池执行外部后端探测，不阻塞 HTTP 请求。"""
    try:
        result = build_adapter(snap).probe()
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=CACHE_TTL_BUSINESS_LOGS_PROBE)
        payload = {
            "probe_id": probe_id,
            "state": "completed",
            "profile_id": snap.id,
            "profile_revision": str(snap.revision),
            "actor_ref": actor_ref,
            "read": result.read,
            "write": result.write,
            "purge": result.purge,
            "error_code": result.error_code,
            "expires_at": expires_at.isoformat(),
        }
    except Exception:
        payload = {
            "probe_id": probe_id,
            "state": "failed",
            "profile_id": snap.id,
            "profile_revision": str(snap.revision),
            "actor_ref": actor_ref,
            "read": False,
            "write": False,
            "purge": False,
            "error_code": "PROBE_ERROR",
            "expires_at": datetime.now(timezone.utc).isoformat(),
        }
    cache.set(f"{CACHE_PREFIX_BUSINESS_LOGS_PROBE}{probe_id}", payload, timeout=CACHE_TTL_BUSINESS_LOGS_PROBE)


def _actor_ref(request) -> str:
    user = getattr(request, "user", None)
    uid = getattr(user, "id", None)
    return f"user:{uid}" if uid is not None else "anonymous"


def _has_permission(request, code: str) -> bool:
    """使用宿主统一鉴权服务检查当前请求主体是否具备指定日志存储权限。"""
    from src.apps.core.authz.service import default_authorization_service
    from src.apps.core.contracts.modules import PermissionRequirement

    context = getattr(request, "context", None)
    if context is not None:
        return bool(default_authorization_service.check(context, PermissionRequirement.any(code)).allowed)
    return False


def _sanitize_profile(profile: LogBackendProfile) -> dict:
    return {
        "profile_id": str(profile.id),
        "driver": profile.driver,
        "profile_revision": str(profile.revision),
        "endpoint": profile.endpoint,
        "database_name": profile.database_name,
        "tenant_ref": profile.tenant_ref,
        "tls_profile": profile.tls_profile,
        "credential_configured": bool(profile.credential_ref),
    }


def _validate_endpoint_safety(endpoint: str | None, driver: str) -> None:
    if driver == "django":
        return
    if not endpoint:
        raise serializers.ValidationError({"endpoint": "外部后端必须提供 endpoint"})
    from urllib.parse import urlparse

    parsed = urlparse(endpoint)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise serializers.ValidationError({"endpoint": "endpoint 仅允许合法的 http/https 地址"})
    if parsed.username or parsed.password:
        raise serializers.ValidationError({"endpoint": "禁止在 endpoint 中嵌入明文凭证，请使用 credential_ref"})


def _idempotency_hash(payload: dict) -> str:
    cleaned = {k: v for k, v in payload.items() if k not in {"code", "otp", "guard_receipt"}}
    canonical = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), default=str)
    return sha256(canonical.encode("utf-8")).hexdigest()


_MESSAGE_KEYS = {
    "FORBIDDEN": "denied",
    "OTP_REQUIRED": "verify",
    "OTP_UNAVAILABLE": "unavailable",
    "INVALID_PARAMS": "invalid",
    "INVALID_SOURCE_KIND": "invalid",
    "MIGRATION_ACTIVE": "locked",
    "PROBE_NOT_FOUND": "recheck",
    "PROBE_EXPIRED": "recheck",
    "PROBE_MISMATCH": "recheck",
    "VERSION_CONFLICT": "stale",
    "PROFILE_VERSION_MISMATCH": "stale",
    "EPOCH_MISMATCH": "stale",
    "INVALID_STATE_TRANSITION": "stale",
}


def _error(code: str, message: str, http_status: int, *, retryable: bool = False) -> Response:
    return Response(
        {
            "status": 0,
            "code": code,
            "message": message,
            "messageKey": f"businessLogs.{_MESSAGE_KEYS.get(code, 'failure')}",
            "data": {"retryable": retryable},
        },
        status=http_status,
    )


def _ok(data: dict, http_status: int = status.HTTP_200_OK) -> Response:
    return Response(
        {"status": 1, "message": "success", "data": data},
        status=http_status,
    )


class ProfileWriteSerializer(serializers.Serializer):
    """创建或更新未激活候选后端配置档案（拒绝未知字段）。"""

    code = serializers.CharField(required=False, allow_blank=True, write_only=True)
    driver = serializers.ChoiceField(choices=("django", "clickhouse", "victorialogs"))
    endpoint = serializers.CharField(required=False, allow_null=True, allow_blank=True, max_length=512)
    database_name = serializers.CharField(required=False, allow_null=True, allow_blank=True, max_length=128)
    tenant_ref = serializers.CharField(required=False, allow_null=True, allow_blank=True, max_length=128)
    credential_ref = serializers.CharField(required=False, allow_null=True, allow_blank=True, max_length=256)
    tls_profile = serializers.CharField(required=False, allow_null=True, allow_blank=True, max_length=128)
    expected_revision = serializers.CharField(required=True)

    def validate(self, attrs):
        unknown = set(self.initial_data.keys()) - set(self.fields.keys())
        if unknown:
            raise serializers.ValidationError({k: "unknown field" for k in sorted(unknown)})
        _validate_endpoint_safety(attrs.get("endpoint"), attrs["driver"])
        if attrs.get("tls_profile") == "insecure":
            raise serializers.ValidationError({"tls_profile": "不允许关闭证书验证"})
        if attrs.get("credential_ref") and not attrs["credential_ref"].startswith("secret:"):
            raise serializers.ValidationError({"credential_ref": "请选择受管凭证引用"})
        try:
            int(attrs["expected_revision"])
        except ValueError as exc:
            raise serializers.ValidationError({"expected_revision": "must be decimal integer string"}) from exc
        return attrs


class ProbeCreateSerializer(serializers.Serializer):
    profile_id = serializers.UUIDField()
    profile_revision = serializers.RegexField(r"^[0-9]{1,18}$")

    def validate(self, attrs):
        unknown = set(self.initial_data.keys()) - set(self.fields.keys())
        if unknown:
            raise serializers.ValidationError({k: "unknown field" for k in sorted(unknown)})
        return attrs


class SwitchSerializer(serializers.Serializer):
    code = serializers.CharField(required=False, allow_blank=True, write_only=True)
    profile_id = serializers.UUIDField()
    profile_revision = serializers.RegexField(r"^[0-9]{1,18}$")
    expected_epoch = serializers.RegexField(r"^[0-9]{1,18}$")
    probe_id = serializers.UUIDField()

    def validate(self, attrs):
        unknown = set(self.initial_data.keys()) - set(self.fields.keys())
        if unknown:
            raise serializers.ValidationError({k: "unknown field" for k in sorted(unknown)})
        return attrs


class MigrationCreateSerializer(serializers.Serializer):
    code = serializers.CharField(required=False, allow_blank=True, write_only=True)
    source_ref = serializers.CharField(max_length=128)
    source_kind = serializers.ChoiceField(
        choices=("legacy_audit", "legacy_output", "django", "clickhouse", "victorialogs")
    )
    expected_epoch = serializers.RegexField(r"^[0-9]{1,18}$")
    kinds = serializers.ListField(child=serializers.CharField(max_length=96), required=False, default=list)
    dry_run = serializers.BooleanField(required=False, default=False)

    def to_internal_value(self, data):
        normalized = dict(data) if isinstance(data, dict) else {}
        time_from = normalized.pop("from", None)
        time_to = normalized.pop("to", None)
        ret = super().to_internal_value(normalized)
        ret["time_from"] = time_from
        ret["time_to"] = time_to
        return ret


class MigrationActionSerializer(serializers.Serializer):
    code = serializers.CharField(required=False, allow_blank=True, write_only=True)
    expected_version = serializers.CharField()


class LogStorageConfigAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        if not _has_permission(request, "setting.log_storage.read"):
            return _error("FORBIDDEN", "permission denied", status.HTTP_403_FORBIDDEN)
        routing = get_routing_snapshot(force_refresh=True)
        adapter = build_adapter(routing.profile)
        caps = adapter.capabilities()
        cap_list = [name for name, enabled in (("query", caps.query), ("append", caps.append), ("purge", caps.purge)) if enabled]
        return _ok({
            "profile_id": routing.profile.id,
            "driver": routing.profile.driver,
            "profile_revision": str(routing.profile.revision),
            "endpoint": routing.profile.endpoint,
            "database_name": routing.profile.database_name,
            "tenant_ref": routing.profile.tenant_ref,
            "tls_profile": routing.profile.tls_profile,
            "credential_configured": bool(routing.profile.credential_ref),
            "epoch": str(routing.epoch),
            "active_migration_id": routing.active_migration_id,
            "capabilities": cap_list,
        })


class LogStorageHealthAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        if not _has_permission(request, "setting.log_storage.read"):
            return _error("FORBIDDEN", "permission denied", status.HTTP_403_FORBIDDEN)
        h = BusinessLogService().health()
        return _ok({
            "epoch": str(h.epoch),
            "read_state": h.read_state,
            "write_state": h.write_state,
            "pending_count": str(h.pending_count),
            "quarantined_count": str(h.quarantined_count),
            "pending_bytes": str(h.pending_bytes),
            "oldest_pending_at": h.oldest_pending_at.isoformat() if h.oldest_pending_at else None,
            "last_error_code": h.last_error_code,
            "confirmed_through": h.confirmed_through.isoformat() if h.confirmed_through else None,
        })


class LogStorageProfilesAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        if not _has_permission(request, "setting.log_storage.manage"):
            return _error("FORBIDDEN", "permission denied", status.HTTP_403_FORBIDDEN)
        ser = ProfileWriteSerializer(data=request.data)
        if not ser.is_valid():
            return _error("INVALID_PARAMS", "validation failed", status.HTTP_400_BAD_REQUEST)
        data = ser.validated_data
        otp_err = _verify_sensitive_otp(request, data)
        if otp_err is not None:
            return otp_err
        cached_resp, idem_key, idem_hash = _check_idempotency(request, "profiles:create", data)
        if cached_resp is not None:
            return cached_resp
        if int(data["expected_revision"]) != 0:
            return _error("VERSION_CONFLICT", "new profile expected_revision must be 0", status.HTTP_409_CONFLICT)
        profile = LogBackendProfile.objects.create(
            id=uuid.uuid4(),
            driver=data["driver"],
            endpoint=data.get("endpoint") or None,
            database_name=data.get("database_name") or None,
            tenant_ref=data.get("tenant_ref") or None,
            credential_ref=data.get("credential_ref") or None,
            tls_profile=data.get("tls_profile") or None,
            revision=1,
            enabled=0,
        )
        resp = _ok(_sanitize_profile(profile), status.HTTP_201_CREATED)
        _save_idempotency(idem_key, idem_hash, resp)
        return resp


class LogStorageProfileDetailAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, profile_id: uuid.UUID):
        if not _has_permission(request, "setting.log_storage.manage"):
            return _error("FORBIDDEN", "permission denied", status.HTTP_403_FORBIDDEN)
        ser = ProfileWriteSerializer(data=request.data)
        if not ser.is_valid():
            return _error("INVALID_PARAMS", "validation failed", status.HTTP_400_BAD_REQUEST)
        data = ser.validated_data
        otp_err = _verify_sensitive_otp(request, data)
        if otp_err is not None:
            return otp_err
        cached_resp, idem_key, idem_hash = _check_idempotency(request, f"profiles:{profile_id}", data)
        if cached_resp is not None:
            return cached_resp
        expected_rev = int(data["expected_revision"])
        with transaction.atomic():
            routing = LogRouting.objects.select_for_update().filter(id=1).first()
            if routing and routing.profile_id == profile_id:
                return _error("ACTIVE_PROFILE_IMMUTABLE", "clone active profile before editing", status.HTTP_409_CONFLICT)
            profile = LogBackendProfile.objects.select_for_update().filter(id=profile_id).first()
            if profile is None:
                return _error("PROFILE_NOT_FOUND", "profile not found", status.HTTP_404_NOT_FOUND)
            if int(profile.revision) != expected_rev:
                return _error("VERSION_CONFLICT", "profile revision mismatch", status.HTTP_409_CONFLICT)
            profile.driver = data["driver"]
            profile.endpoint = data.get("endpoint") or None
            profile.database_name = data.get("database_name") or None
            profile.tenant_ref = data.get("tenant_ref") or None
            profile.credential_ref = data.get("credential_ref") or None
            profile.tls_profile = data.get("tls_profile") or None
            profile.revision = int(profile.revision) + 1
            profile.save()
        resp = _ok(_sanitize_profile(profile))
        _save_idempotency(idem_key, idem_hash, resp)
        return resp


class LogStorageProbesAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        if not _has_permission(request, "setting.log_storage.probe"):
            return _error("FORBIDDEN", "permission denied", status.HTTP_403_FORBIDDEN)
        ser = ProbeCreateSerializer(data=request.data)
        if not ser.is_valid():
            return _error("INVALID_PARAMS", "validation failed", status.HTTP_400_BAD_REQUEST)
        profile_id = ser.validated_data["profile_id"]
        profile_rev = int(ser.validated_data["profile_revision"])
        profile = LogBackendProfile.objects.filter(id=profile_id).first()
        if profile is None or int(profile.revision) != profile_rev:
            return _error("PROFILE_VERSION_MISMATCH", "profile not found or revision stale", status.HTTP_409_CONFLICT)

        probe_id = str(uuid.uuid4())
        snap = ProfileSnapshot(
            id=str(profile.id),
            driver=profile.driver,
            endpoint=profile.endpoint,
            database_name=profile.database_name,
            tenant_ref=profile.tenant_ref,
            credential_ref=profile.credential_ref,
            tls_profile=profile.tls_profile,
            revision=int(profile.revision),
            enabled=bool(profile.enabled),
        )
        cache.set(
            f"{CACHE_PREFIX_BUSINESS_LOGS_PROBE}{probe_id}",
            {
                "probe_id": probe_id,
                "state": "queued",
                "profile_id": str(profile.id),
                "profile_revision": str(profile.revision),
                "actor_ref": _actor_ref(request),
            },
            timeout=CACHE_TTL_BUSINESS_LOGS_PROBE,
        )
        _PROBE_EXECUTOR.submit(_run_probe_async, probe_id, snap, _actor_ref(request))
        return _ok({"probe_id": probe_id, "state": "queued"}, status.HTTP_202_ACCEPTED)


class LogStorageProbeDetailAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, probe_id: uuid.UUID):
        if not _has_permission(request, "setting.log_storage.probe"):
            return _error("FORBIDDEN", "permission denied", status.HTTP_403_FORBIDDEN)
        data = cache.get(f"{CACHE_PREFIX_BUSINESS_LOGS_PROBE}{probe_id}")
        if not isinstance(data, dict):
            return _error("PROBE_NOT_FOUND", "probe expired or not found", status.HTTP_404_NOT_FOUND)
        safe = {k: v for k, v in data.items() if k != "actor_ref"}
        return _ok(safe)


class LogStorageSwitchesAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        if not _has_permission(request, "setting.log_storage.manage"):
            return _error("FORBIDDEN", "permission denied", status.HTTP_403_FORBIDDEN)
        ser = SwitchSerializer(data=request.data)
        if not ser.is_valid():
            return _error("INVALID_PARAMS", "validation failed", status.HTTP_400_BAD_REQUEST)
        data = ser.validated_data
        otp_err = _verify_sensitive_otp(request, data)
        if otp_err is not None:
            return otp_err
        cached_resp, idem_key, idem_hash = _check_idempotency(request, "switches", data)
        if cached_resp is not None:
            return cached_resp
        profile_id = data["profile_id"]
        profile_rev = int(data["profile_revision"])
        expected_epoch = int(data["expected_epoch"])
        probe_id = str(data["probe_id"])

        probe = cache.get(f"{CACHE_PREFIX_BUSINESS_LOGS_PROBE}{probe_id}")
        if not isinstance(probe, dict):
            return _error("PROBE_EXPIRED", "valid probe required before switching", status.HTTP_409_CONFLICT)
        if (
            probe.get("profile_id") != str(profile_id)
            or probe.get("profile_revision") != str(profile_rev)
            or probe.get("actor_ref") != _actor_ref(request)
            or not probe.get("read")
            or not probe.get("write")
        ):
            return _error("PROBE_MISMATCH", "probe does not match target profile/revision/actor or failed", status.HTTP_409_CONFLICT)

        now = dj_timezone.now().astimezone(timezone.utc)
        with transaction.atomic():
            routing = LogRouting.objects.select_for_update().filter(id=1).first()
            if routing is None:
                return _error("ROUTING_MISSING", "routing singleton missing", status.HTTP_503_SERVICE_UNAVAILABLE)
            if routing.active_migration_id is not None:
                return _error("MIGRATION_ACTIVE", "cannot switch backend while migration lock is held", status.HTTP_409_CONFLICT)
            if int(routing.epoch) != expected_epoch:
                return _error("EPOCH_MISMATCH", "routing epoch conflict", status.HTTP_409_CONFLICT)
            profile = LogBackendProfile.objects.select_for_update().filter(id=profile_id).first()
            if profile is None or int(profile.revision) != profile_rev:
                return _error("PROFILE_VERSION_MISMATCH", "profile not found or revision stale", status.HTTP_409_CONFLICT)
            profile.enabled = 1
            profile.save(update_fields=["enabled"])
            routing.profile = profile
            routing.epoch = int(routing.epoch) + 1
            routing.state = "normal"
            routing.updated_by = _actor_ref(request)
            routing.updated_at = now
            routing.save(update_fields=["profile", "epoch", "state", "updated_by", "updated_at"])
            new_epoch = routing.epoch
            transaction.on_commit(invalidate_routing_cache)

        resp = _ok({"epoch": str(new_epoch), "profile_id": str(profile.id), "state": "normal"})
        _save_idempotency(idem_key, idem_hash, resp)
        return resp


class LogStorageMigrationsAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        if not _has_permission(request, "setting.log_storage.migrate"):
            return _error("FORBIDDEN", "permission denied", status.HTTP_403_FORBIDDEN)
        ser = MigrationCreateSerializer(data=request.data)
        if not ser.is_valid():
            return _error("INVALID_PARAMS", "validation failed", status.HTTP_400_BAD_REQUEST)
        data = ser.validated_data
        idem_key = str(request.headers.get("Idempotency-Key") or "").strip()
        if not idem_key:
            return _error("IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key header is required", status.HTTP_400_BAD_REQUEST)
        try:
            t_from = (
                datetime.fromisoformat(str(data["time_from"]).replace("Z", "+00:00")).astimezone(timezone.utc)
                if data.get("time_from")
                else None
            )
            t_to = (
                datetime.fromisoformat(str(data["time_to"]).replace("Z", "+00:00")).astimezone(timezone.utc)
                if data.get("time_to")
                else None
            )
            spec = MigrationSpec(
                source_ref=data["source_ref"],
                source_kind=data["source_kind"],
                expected_epoch=int(data["expected_epoch"]),
                time_from=t_from,
                time_to=t_to,
                kinds=tuple(data.get("kinds") or ()),
                dry_run=bool(data.get("dry_run", False)),
            )
            job, _ = LogMigrationService().create_migration(
                spec,
                requested_by=_actor_ref(request),
                idempotency_key=idem_key,
            )
        except MigrationError as exc:
            return _error(exc.code, str(exc), exc.status_code)
        except ValueError as exc:
            return _error("INVALID_PARAMS", str(exc), status.HTTP_400_BAD_REQUEST)

        return _ok(
            {"id": str(job.id), "state": job.state, "version": str(job.version), "dry_run": spec.dry_run},
            status.HTTP_202_ACCEPTED,
        )


class LogStorageMigrationDetailAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, job_id: uuid.UUID):
        if not _has_permission(request, "setting.log_storage.migrate"):
            return _error("FORBIDDEN", "permission denied", status.HTTP_403_FORBIDDEN)
        svc = LogMigrationService()
        try:
            job = svc.get_job(job_id)
        except MigrationError as exc:
            return _error(exc.code, str(exc), exc.status_code)
        return _ok(svc.serialize_job(job))


class LogStorageMigrationActionAPIView(APIView):
    permission_classes = [IsAuthenticated]
    action: str = ""

    def post(self, request, job_id: uuid.UUID):
        if not _has_permission(request, "setting.log_storage.migrate"):
            return _error("FORBIDDEN", "permission denied", status.HTTP_403_FORBIDDEN)
        ser = MigrationActionSerializer(data=request.data)
        if not ser.is_valid():
            return _error("INVALID_PARAMS", "validation failed", status.HTTP_400_BAD_REQUEST)
        svc = LogMigrationService()
        try:
            job = svc.transition(
                job_id,
                action=self.action,
                expected_version=int(ser.validated_data["expected_version"]),
                actor=_actor_ref(request),
            )
        except MigrationError as exc:
            return _error(exc.code, str(exc), exc.status_code)
        return _ok({"id": str(job.id), "state": job.state, "version": str(job.version)}, status.HTTP_202_ACCEPTED)
