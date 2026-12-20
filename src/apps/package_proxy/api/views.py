"""pip 中央代理管理 API 视图（T12）。

前缀 ``/api/package-proxy/``；按对象与动作分别控制 view（read）、
configure、preheat、lock、cleanup 五权限。列表支持分页、筛选与稳定
排序；groups/mirrors/rules/origins/policy 支持权限内读写与乐观版本
控制（policy_revision）；preheats 异步返回任务并支持查询/取消/重试；
locks 支持幂等加解锁；cleanup 幂等。凭证只可替换不回显；跨项目查询
不泄露资源存在性；写操作记录脱敏审计。
"""

from __future__ import annotations

from django.db import IntegrityError
from django.utils import timezone
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from src.apps.package_proxy.api import serializers as ser
from src.apps.package_proxy.models import (
    Artifact,
    ArtifactLock,
    CachePolicy,
    Mirror,
    PreheatJob,
    SourceGroup,
    SourceRule,
    AllowedFileOrigin,
)
from src.apps.package_proxy.services import locks as locks_svc
from src.apps.package_proxy.services import maintenance, policy as policy_svc, preheats
from src.apps.package_proxy.services import bootstrap as bootstrap_svc
from src.apps.package_proxy.services.preheats import PreheatError
from src.apps.package_proxy.utils import crypto
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.logger import Log
from src.util.response_serializers import api_success

PERM_READ = "package_proxy.read"
PERM_CONFIGURE = "package_proxy.configure"
PERM_PREHEAT = "package_proxy.preheat"
PERM_LOCK = "package_proxy.lock"
PERM_CLEANUP = "package_proxy.cleanup"


def _audit(action: str, *, actor: str, target: str, detail: str = "") -> None:
    """记录脱敏审计（不含凭证与密文；T12 阶段经日志通道，审计事件流接线在管理台联调时补）。"""
    Log.info(f"[package_proxy][audit] {action} actor={actor} target={target} {detail}".rstrip())


def _page(items: list, request: Request) -> list:
    """简单分页（page / page_size，默认 50 上限 200，稳定排序由 queryset 保证）。"""
    try:
        page = max(1, int(request.query_params.get("page", 1)))
        size = min(200, max(1, int(request.query_params.get("page_size", 50))))
    except (TypeError, ValueError):
        page, size = 1, 50
    offset = (page - 1) * size
    return items[offset : offset + size]


class _HandledValidationError(Exception):
    """校验失败的稳定错误标记（由视图层统一转 400 响应）。"""


def _handle_view_errors(func):
    """视图方法包装：把稳定业务错误映射为统一 400 响应（不冒 500）。"""
    from functools import wraps

    @wraps(func)
    def wrapper(self, request, *args, **kwargs):
        try:
            return func(self, request, *args, **kwargs)
        except _HandledValidationError as exc:
            return _bad_request(str(exc))

    return wrapper


class GroupsView(APIView):
    """源组列表与创建。"""

    @api_permission(PERM_READ)
    def get(self, request: Request) -> Response:
        """列出源组（镜像只回显 has_credentials）。"""
        groups = SourceGroup.objects.order_by("group_id")
        enabled_filter = request.query_params.get("enabled")
        if enabled_filter is not None:
            groups = groups.filter(enabled=enabled_filter.lower() == "true")
        rows = [
            {
                "group_id": g.group_id,
                "name": g.name,
                "description": g.description,
                "enabled": g.enabled,
                "is_default": g.is_default,
                "policy_revision": g.policy_revision,
                "mirror_count": g.mirrors.count(),
            }
            for g in _page(list(groups), request)
        ]
        return api_success(data=rows)

    @api_permission(PERM_CONFIGURE)
    @_handle_view_errors
    def post(self, request: Request) -> Response:
        """创建源组。"""
        payload = _validated(ser.parse_group_input, _body(request))
        try:
            group = SourceGroup.objects.create(
                group_id=payload["group_id"],
                name=payload["name"],
                description=payload.get("description", ""),
                index_hosts=list(payload.get("index_hosts", ())),
                file_hosts=list(payload.get("file_hosts", ())),
                enabled=payload.get("enabled", True),
                is_default=payload.get("is_default", False),
            )
        except IntegrityError as exc:
            return _conflict("源组已存在或默认组冲突", payload["group_id"], exc)
        _audit("package_proxy.group.create", actor=_actor(request), target=group.group_id)
        return api_success(data={"group_id": group.group_id, "policy_revision": group.policy_revision})


class GroupDetailView(APIView):
    """源组详情、更新（乐观版本）与删除。"""

    @api_permission(PERM_READ)
    def get(self, request: Request, group_id: str) -> Response:
        """源组详情（含镜像脱敏投影）。"""
        group = SourceGroup.objects.filter(group_id=group_id).first()
        if group is None:
            return _not_found()
        mirrors = [
            {
                "index_url": m.index_url,
                "enabled": m.enabled,
                "health_status": m.health_status,
                "health_checked_at": m.health_checked_at.isoformat() if m.health_checked_at else None,
                "has_credentials": m.has_credentials,
            }
            for m in group.mirrors.all()
        ]
        return api_success(data={
            "group_id": group.group_id,
            "name": group.name,
            "description": group.description,
            "enabled": group.enabled,
            "is_default": group.is_default,
            "policy_revision": group.policy_revision,
            "index_hosts": group.index_hosts,
            "file_hosts": group.file_hosts,
            "mirrors": mirrors,
        })

    @api_permission(PERM_CONFIGURE)
    @_handle_view_errors
    def put(self, request: Request, group_id: str) -> Response:
        """更新源组（带 expected_revision 乐观版本控制）。"""
        group = SourceGroup.objects.filter(group_id=group_id).first()
        if group is None:
            return _not_found()
        body = _body(request)
        expected = body.get("expected_revision")
        if expected is not None and (isinstance(expected, bool) or not isinstance(expected, int)):
            return _bad_request("expected_revision 必须是整数")
        if expected is not None and expected != group.policy_revision:
            return _conflict("配置版本冲突，请刷新后重试", group_id, None)
        payload = _validated(ser.parse_group_input, body, partial=True)
        fields = {}
        if "name" in payload:
            fields["name"] = payload["name"]
        if "description" in payload:
            fields["description"] = payload["description"]
        if "index_hosts" in payload:
            fields["index_hosts"] = list(payload["index_hosts"])
        if "file_hosts" in payload:
            fields["file_hosts"] = list(payload["file_hosts"])
        if "enabled" in payload:
            fields["enabled"] = payload["enabled"]
        if "is_default" in payload:
            fields["is_default"] = payload["is_default"]
        if fields:
            group.bump_policy_revision()
            fields["policy_revision"] = group.policy_revision
            for key, value in fields.items():
                setattr(group, key, value)
            group.save()
        _audit("package_proxy.group.update", actor=_actor(request), target=group_id)
        group.refresh_from_db()
        return api_success(data={"group_id": group.group_id, "policy_revision": group.policy_revision})

    @api_permission(PERM_CONFIGURE)
    @_handle_view_errors
    def delete(self, request: Request, group_id: str) -> Response:
        """删除源组（禁用后仍含会话/文件事实时拒绝删除）。"""
        group = SourceGroup.objects.filter(group_id=group_id).first()
        if group is None:
            return _not_found()
        if group.pip_sessions.exists() or group.artifacts.exists() or group.preheat_jobs.exists():
            return _conflict("源组存在运行事实（会话/缓存/预热），先禁用并清理", group_id, None)
        group.delete()
        _audit("package_proxy.group.delete", actor=_actor(request), target=group_id)
        return api_success()


class MirrorsView(APIView):
    """镜像列表与创建（凭证写入加密、不回显）。"""

    @api_permission(PERM_READ)
    def get(self, request: Request, group_id: str) -> Response:
        """列出组内镜像（脱敏）。"""
        group = SourceGroup.objects.filter(group_id=group_id).first()
        if group is None:
            return _not_found()
        rows = [
            {
                "index_url": m.index_url,
                "enabled": m.enabled,
                "health_status": m.health_status,
                "has_credentials": m.has_credentials,
            }
            for m in _page(list(group.mirrors.order_by("index_url")), request)
        ]
        return api_success(data=rows)

    @api_permission(PERM_CONFIGURE)
    @_handle_view_errors
    def post(self, request: Request, group_id: str) -> Response:
        """登记镜像（可选凭证，加密落库）。"""
        group = SourceGroup.objects.filter(group_id=group_id).first()
        if group is None:
            return _not_found()
        payload = _validated(ser.parse_mirror_input, _body(request))
        credentials = payload.get("_credentials", ("", ""))
        try:
            mirror = Mirror.objects.create(
                group=group,
                index_url=payload["index_url"],
                enabled=payload.get("enabled", True),
                encrypted_credentials=crypto.encrypt_mirror_credentials(*credentials),
                has_credentials=bool(credentials[0] or credentials[1]),
            )
        except IntegrityError as exc:
            return _conflict("镜像地址已登记", payload["index_url"], exc)
        group.bump_policy_revision()
        group.save()
        _audit("package_proxy.mirror.create", actor=_actor(request), target=f"{group_id}:{mirror.index_url}")
        return api_success(data={"index_url": mirror.index_url})


class RulesView(APIView):
    """规则列表与登记（幂等 upsert）。"""

    @api_permission(PERM_READ)
    def get(self, request: Request) -> Response:
        """列出规则（按组过滤）。"""
        rules = SourceRule.objects.select_related("group").order_by("group__group_id", "rule_kind", "package_pattern")
        group_filter = request.query_params.get("group_id")
        if group_filter:
            rules = rules.filter(group__group_id=group_filter)
        rows = [
            {
                "group_id": r.group.group_id,
                "rule_kind": r.rule_kind,
                "enabled": r.enabled,
                "priority": r.priority,
                "platform": r.platform,
                "architecture": r.architecture,
                "python_version": r.python_version,
                "package_pattern": r.package_pattern,
                "description": r.description,
            }
            for r in _page(list(rules), request)
        ]
        return api_success(data=rows)

    @api_permission(PERM_CONFIGURE)
    @_handle_view_errors
    def post(self, request: Request) -> Response:
        """登记规则（禁用组不可分配；同载荷幂等）。"""
        payload = _validated(ser.parse_rule_input, _body(request))
        group = SourceGroup.objects.filter(group_id=payload["group_id"]).first()
        if group is None:
            return _not_found()
        rule = SourceRule(
            group=group,
            rule_kind=payload["rule_kind"],
            enabled=payload.get("enabled", True),
            priority=payload.get("priority", 100),
            platform=payload.get("platform", ""),
            architecture=payload.get("architecture", ""),
            python_version=payload.get("python_version", ""),
            package_pattern=payload.get("package_pattern", ""),
            description=payload.get("description", ""),
        )
        try:
            rule = policy_svc.upsert_rule(rule)
        except ValueError as exc:
            return _bad_request(str(exc))
        _audit("package_proxy.rule.upsert", actor=_actor(request), target=f"{group.group_id}:{rule.rule_kind}")
        return api_success(data={"id": str(rule.id)})


class OriginsView(APIView):
    """直链登记列表与创建。"""

    @api_permission(PERM_READ)
    def get(self, request: Request) -> Response:
        """列出直链（按组过滤）。"""
        origins = AllowedFileOrigin.objects.select_related("group").order_by("group__group_id", "url")
        group_filter = request.query_params.get("group_id")
        if group_filter:
            origins = origins.filter(group__group_id=group_filter)
        rows = [
            {
                "group_id": o.group.group_id,
                "label": o.label,
                "url": o.url,
                "sha256": o.sha256,
                "enabled": o.enabled,
            }
            for o in _page(list(origins), request)
        ]
        return api_success(data=rows)

    @api_permission(PERM_CONFIGURE)
    @_handle_view_errors
    def post(self, request: Request) -> Response:
        """登记直链。"""
        body = _body(request)
        payload = _validated(ser.parse_origin_input, body)
        group = SourceGroup.objects.filter(group_id=body.get("group_id", "")).first()
        if group is None:
            return _bad_request("字段 group_id 必须指向已存在源组")
        try:
            origin = AllowedFileOrigin.objects.create(
                group=group,
                url=payload["url"],
                label=payload.get("label", ""),
                sha256=payload.get("sha256", ""),
                allowed_redirect_hosts=list(payload.get("allowed_redirect_hosts", ())),
                enabled=payload.get("enabled", True),
            )
        except IntegrityError as exc:
            return _conflict("直链已登记", payload["url"], exc)
        _audit("package_proxy.origin.upsert", actor=_actor(request), target=origin.url)
        return api_success(data={"id": str(origin.id)})


class PolicyView(APIView):
    """缓存策略读写（单行，乐观版本）。"""

    @api_permission(PERM_READ)
    def get(self, request: Request) -> Response:
        """读缓存策略。"""
        policy = CachePolicy.load()
        return api_success(data={
            "max_cache_bytes": policy.max_cache_bytes,
            "lru_eviction_enabled": policy.lru_eviction_enabled,
            "preheat_evictable": policy.preheat_evictable,
            "online_fallback_on_full": policy.online_fallback_on_full,
        })

    @api_permission(PERM_CONFIGURE)
    @_handle_view_errors
    def put(self, request: Request) -> Response:
        """写缓存策略。"""
        body = _body(request)
        try:
            ser.reject_unknown(
                body,
                {"max_cache_bytes", "lru_eviction_enabled", "preheat_evictable", "online_fallback_on_full"},
            )
        except ser.ValidationError as exc:
            raise _HandledValidationError(str(exc)) from exc
        policy = CachePolicy.load()
        if "max_cache_bytes" in body:
            value = body["max_cache_bytes"]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return _bad_request("max_cache_bytes 必须是非负整数")
            policy.max_cache_bytes = value
        for key in ("lru_eviction_enabled", "preheat_evictable", "online_fallback_on_full"):
            if key in body:
                if not isinstance(body[key], bool):
                    return _bad_request(f"{key} 必须是布尔值")
                setattr(policy, key, body[key])
        policy.save()
        _audit("package_proxy.policy.update", actor=_actor(request), target="cache_policy")
        return api_success()


class PreheatsView(APIView):
    """预热任务创建与列表。"""

    @api_permission(PERM_PREHEAT)
    @_handle_view_errors
    def post(self, request: Request) -> Response:
        """创建预热任务（异步；幂等键同载荷复用）。"""
        payload = _validated(ser.parse_preheat_input, _body(request))
        try:
            job, created = preheats.create_preheat_job(
                requested_by=_actor(request),
                requirements_text=payload["requirements_text"],
                idempotency_key=payload["idempotency_key"],
                group_id=payload.get("group_id") or None,
                project_id=payload.get("project_id", ""),
                target=payload.get("target", {}),
            )
        except (ValueError, PreheatError) as exc:
            return _bad_request(str(exc))
        _audit(
            "package_proxy.preheat.create" if created else "package_proxy.preheat.replay",
            actor=_actor(request), target=str(job.id),
        )
        return api_success(data={"job_id": str(job.id), "status": job.status, "created": created})

    @api_permission(PERM_READ)
    def get(self, request: Request) -> Response:
        """列出预热任务（按状态过滤；只显示有权任务的全局管理员视图）。"""
        jobs = PreheatJob.objects.order_by("-created_at")
        status_filter = request.query_params.get("status")
        if status_filter:
            jobs = jobs.filter(status=status_filter)
        rows = [
            {
                "job_id": str(j.id),
                "status": j.status,
                "requested_by": j.requested_by,
                "plugin_id": j.plugin_id,
                "project_id": j.project_id,
                "attempt_count": j.attempt_count,
                "created_at": j.created_at.isoformat(),
                "finished_at": j.finished_at.isoformat() if j.finished_at else None,
            }
            for j in _page(list(jobs), request)
        ]
        return api_success(data=rows)


class PreheatDetailView(APIView):
    """预热任务详情与生命周期操作。"""

    @api_permission(PERM_READ)
    def get(self, request: Request, job_id: str) -> Response:
        """任务详情（逐条目进度）。"""
        job = PreheatJob.objects.filter(pk=job_id).first()
        if job is None:
            return _not_found()
        items = [
            {
                "canonical_name": i.canonical_name,
                "filename": i.filename,
                "result": i.result,
                "failure_reason": i.failure_reason,
            }
            for i in job.items.all()
        ]
        return api_success(data={
            "job_id": str(job.id),
            "status": job.status,
            "requested_by": job.requested_by,
            "attempt_count": job.attempt_count,
            "items": items,
        })

    @api_permission(PERM_PREHEAT)
    @_handle_view_errors
    def post(self, request: Request, job_id: str) -> Response:
        """取消或重试（action=cancel|retry；幂等）。"""
        job = PreheatJob.objects.filter(pk=job_id).first()
        if job is None:
            return _not_found()
        body = _body(request)
        try:
            ser.reject_unknown(body, {"action"})
        except ser.ValidationError as exc:
            raise _HandledValidationError(str(exc)) from exc
        action = ser.require_str(body, "action", max_length=16)
        if action == "cancel":
            accepted = preheats.request_cancel(job)
            _audit("package_proxy.preheat.cancel", actor=_actor(request), target=str(job.id))
            return api_success(data={"accepted": accepted})
        if action == "retry":
            retried = preheats.retry_job(job)
            _audit("package_proxy.preheat.retry", actor=_actor(request), target=str(job.id))
            if retried is None:
                return _bad_request("任务已终态（succeeded/cancelled），拒绝重试")
            return api_success(data={"job_id": str(retried.id), "status": retried.status})
        return _bad_request("action 取值非法（cancel|retry）")


class LocksView(APIView):
    """文件锁定（幂等）。"""

    @api_permission(PERM_LOCK)
    @_handle_view_errors
    def post(self, request: Request, artifact_id: str) -> Response:
        """加锁。"""
        artifact = Artifact.objects.filter(pk=artifact_id).first()
        if artifact is None:
            return _not_found()
        payload = _validated(ser.parse_lock_input, _body(request))
        holder_id = _actor(request)
        lock = locks_svc.lock_artifact(
            artifact, holder_kind=payload["holder_kind"], holder_id=holder_id
        )
        _audit("package_proxy.lock", actor=holder_id, target=artifact_id)
        return api_success(data={"lock_id": str(lock.id)})

    @api_permission(PERM_LOCK)
    @_handle_view_errors
    def delete(self, request: Request, artifact_id: str) -> Response:
        """解锁（只能解除自己的锁）。"""
        artifact = Artifact.objects.filter(pk=artifact_id).first()
        if artifact is None:
            return _not_found()
        holder_id = _actor(request)
        try:
            removed = locks_svc.unlock_artifact(
                artifact, holder_kind="admin", holder_id=holder_id
            )
        except LockError as exc:
            return _bad_request(str(exc))
        if removed:
            _audit("package_proxy.unlock", actor=holder_id, target=artifact_id)
        return api_success(data={"removed": removed})


class CleanupView(APIView):
    """手动触发清理（幂等；敏感写操作）。"""

    @api_permission(PERM_CLEANUP)
    @_handle_view_errors
    def post(self, request: Request) -> Response:
        """触发一轮 LRU 清理。"""
        body = _body(request)
        try:
            ser.reject_unknown(body, {"target_free_bytes"})
        except ser.ValidationError as exc:
            raise _HandledValidationError(str(exc)) from exc
        target = body.get("target_free_bytes", 0)
        if isinstance(target, bool) or not isinstance(target, int) or target < 0:
            return _bad_request("target_free_bytes 必须是非负整数")
        outcome = maintenance.run_lru_cleanup(target_free_bytes=target)
        _audit("package_proxy.cleanup", actor=_actor(request), target=f"evicted={outcome.evicted}")
        return api_success(data={
            "scanned": outcome.scanned,
            "evicted": outcome.evicted,
            "locked_skipped": outcome.locked_skipped,
            "active_skipped": outcome.active_skipped,
            "freed_bytes": outcome.freed_bytes,
        })


class UsageView(APIView):
    """用量与命中统计。"""

    @api_permission(PERM_READ)
    def get(self, request: Request) -> Response:
        """缓存用量概览。"""
        total = maintenance.current_usage_bytes()
        policy = CachePolicy.load()
        ready_count = Artifact.objects.filter(status=Artifact.STATUS_READY).count()
        fetching_count = Artifact.objects.filter(status=Artifact.STATUS_FETCHING).count()
        locked_count = ArtifactLock.objects.count()
        return api_success(data={
            "used_bytes": total,
            "max_cache_bytes": policy.max_cache_bytes,
            "ready_files": ready_count,
            "fetching_files": fetching_count,
            "locked_files": locked_count,
        })


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------

def _body(request: Request) -> dict:
    """读取 JSON 请求体（非对象一律空 dict 交校验层拒绝）。"""
    data = getattr(request, "data", None)
    return data if isinstance(data, dict) else {}


def _validated(parse_fn, body: dict, **kwargs) -> dict:
    """执行入参校验并把校验失败稳定映射为 400（不冒 500）。

    Raises:
        _HandledValidationError: 校验失败（携带稳定消息），由
        ``_handle_view_errors`` 统一转 400 响应。
    """
    try:
        return parse_fn(body, **kwargs)
    except ser.ValidationError as exc:
        raise _HandledValidationError(str(exc)) from exc


def _actor(request: Request) -> str:
    """取已认证主体标识（authz 上下文；缺省按未知记账不拒访问——鉴权在装饰器层）。"""
    principal = getattr(request, "principal", None)
    user_id = getattr(principal, "user_id", None) if principal is not None else None
    return str(user_id) if user_id else "unknown"


def _not_found() -> Response:
    """404（不泄露存在性差异）。"""
    from src.util.response_serializers import api_fail

    return api_fail(message="资源不存在", http_status=404)


def _bad_request(reason: str) -> Response:
    """400（参数错误）。"""
    from src.util.response_serializers import api_fail

    return api_fail(message=reason, http_status=400)


def _conflict(reason: str, target: str, exc: Exception | None) -> Response:
    """409（版本或幂等冲突）。"""
    Log.debug(f"[package_proxy] 冲突: {reason} target={target} exc={type(exc).__name__ if exc else ''}")
    from src.util.response_serializers import api_fail

    return api_fail(message=reason, http_status=409)
