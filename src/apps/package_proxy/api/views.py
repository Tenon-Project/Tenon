"""pip 中央代理管理 API 视图（T12）。

前缀 ``/api/package-proxy/``；按对象与动作分别控制 view（read）、
configure、preheat、lock、cleanup 五权限。列表支持分页、筛选与稳定
排序；groups/mirrors/rules/origins/policy 支持权限内读写与乐观版本
控制（policy_revision）；preheats 异步返回任务并支持查询/取消/重试；
locks 支持幂等加解锁；cleanup 幂等。凭证只可替换不回显；跨项目查询
不泄露资源存在性；写操作记录脱敏审计。
"""

from __future__ import annotations

import hashlib
from urllib.parse import urlsplit, urlunsplit

from django.db import IntegrityError, transaction
from django.db.models import Count, Prefetch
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
from src.apps.package_proxy.services.locks import LockError
from src.apps.package_proxy.services.preheats import PreheatError
from src.apps.package_proxy.services.preheat_presentation import job_summary, plugin_display_names, requester_names, summary_query
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.logger import Log
from src.util.pageUtils import parse_positive_int
from src.util.response_serializers import api_success

PERM_READ = "package_proxy.read"
PERM_CONFIGURE = "package_proxy.configure"
PERM_PREHEAT = "package_proxy.preheat"
PERM_LOCK = "package_proxy.lock"
PERM_CLEANUP = "package_proxy.cleanup"
# 手动清理入队复用调度巡检的 Worker 任务类型（载荷带目标字节）


def _audit(action: str, *, actor: str, target: str, detail: str = "") -> None:
    """写入脱敏审计记录（package_proxy 目标类型）。"""
    from src.apps.core.audit.actions import write_registered_audit

    write_registered_audit(
        action_id=action, actor=int(actor), target_type="package_proxy",
        target_id=str(target), payload={"target": str(target)},
    )


def _page(items: list, request: Request) -> list:
    """统一分页（page / pageSize，默认 50，上限 200）。"""
    page = parse_positive_int(request.query_params.get("page"), 1)
    size = parse_positive_int(request.query_params.get("pageSize"), 50, maximum=200)
    offset = (page - 1) * size
    return items[offset : offset + size]


class _HandledValidationError(Exception):
    """校验失败的稳定错误标记（由视图层统一转 400 响应）。"""


def _handle_view_errors(func):
    """视图方法包装：把稳定业务错误映射为统一 400 响应（不冒 500）。"""
    from functools import wraps

    @wraps(func)
    def wrapper(self, request, *args, **kwargs):
        """执行视图方法并把稳定业务错误转换为 400 响应。"""
        try:
            return func(self, request, *args, **kwargs)
        except _HandledValidationError as exc:
            return _bad_request(str(exc))

    return wrapper


def _mirror_display_url(value: str) -> str:
    """展示镜像地址时去除 URL 凭证与查询参数。"""
    parts = urlsplit(value)
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))


def _sync_group_indexes(group: SourceGroup, urls: tuple[str, ...]) -> None:
    """按声明地址同步源组镜像：复用既有条目、不破坏凭证与既有产物引用。"""
    existing = list(group.mirrors.select_for_update())
    retained = set()
    for url in urls:
        matches = [mirror for mirror in existing if _mirror_display_url(mirror.index_url) == url]
        if len(matches) > 1:
            raise _HandledValidationError("已存在多个同地址镜像，请在镜像详情中处理")
        if matches:
            mirror = matches[0]
            if not mirror.enabled:
                mirror.enabled = True
                mirror.save(update_fields=["enabled"])
        else:
            mirror = Mirror.objects.create(group=group, index_url=url)
        retained.add(mirror.pk)
    group.mirrors.filter(enabled=True).exclude(pk__in=retained).update(enabled=False)


class GroupsView(APIView):
    """源组列表与创建。"""

    @api_permission(PERM_READ)
    def get(self, request: Request) -> Response:
        """列出源组和不含凭证的镜像地址。"""
        groups = SourceGroup.objects.annotate(mirror_count=Count("mirrors")).prefetch_related(
            Prefetch("mirrors", queryset=Mirror.objects.only("group_id", "index_url", "enabled").order_by("index_url")),
        ).order_by("group_id")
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
                "mirror_count": g.mirror_count,
                "mirror_urls": [_mirror_display_url(m.index_url) for m in g.mirrors.all() if m.enabled],
                "index_hosts": g.index_hosts,
                "file_hosts": g.file_hosts,
            }
            for g in _page(groups, request)
        ]
        return api_success(data=rows)

    @api_permission(PERM_CONFIGURE)
    @_handle_view_errors
    def post(self, request: Request) -> Response:
        """创建源组。"""
        payload = _validated(ser.parse_group_input, _body(request))
        try:
            with transaction.atomic():
                group = SourceGroup.objects.create(
                    group_id=payload["group_id"],
                    name=payload["name"],
                    description=payload.get("description", ""),
                    index_hosts=list(payload.get("index_hosts", ())),
                    file_hosts=list(payload.get("file_hosts", ())),
                    enabled=payload.get("enabled", True),
                    is_default=payload.get("is_default", False),
                )
                if "index_urls" in payload:
                    _sync_group_indexes(group, payload["index_urls"])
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
                "proxy_url": m.proxy_url,
                "has_proxy_credentials": m.has_proxy_credentials,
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
        if fields or "index_urls" in payload:
            fields["policy_revision"] = group.policy_revision + 1
            try:
                with transaction.atomic():
                    updated = SourceGroup.objects.filter(
                        pk=group.pk, policy_revision=group.policy_revision
                    ).update(**fields)
                    if not updated:
                        return _conflict("配置版本冲突，请刷新后重试", group_id, None)
                    if "index_urls" in payload:
                        _sync_group_indexes(group, payload["index_urls"])
            except IntegrityError as exc:
                return _conflict("默认源组冲突", group_id, exc)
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
                "proxy_url": m.proxy_url,
                "has_proxy_credentials": m.has_proxy_credentials,
            }
            for m in _page(group.mirrors.order_by("index_url"), request)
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
            from ..services.mirrors import save_mirror
            mirror = save_mirror(group_id, payload["index_url"], credentials, enabled=payload.get("enabled", True),
                                 proxy_url=payload.get("proxy_url"), proxy_credentials=payload.get("proxy_credentials"))
        except SourceGroup.DoesNotExist:
            return _not_found()
        except ValueError:
            return _bad_request("代理配置无效")
        except IntegrityError as exc:
            return _conflict("镜像地址已登记", payload["index_url"], exc)
        _audit("package_proxy.mirror.create", actor=_actor(request), target=str(mirror.pk))
        return api_success(data={"index_url": mirror.index_url})

    @api_permission(PERM_CONFIGURE)
    @_handle_view_errors
    def put(self, request: Request, group_id: str) -> Response:
        """轮换镜像凭证或地址（带 expected_revision 乐观版本控制）。"""
        from ..services.mirrors import save_mirror, StaleRevision

        payload = _validated(ser.parse_rotation, _body(request))
        try:
            mirror = save_mirror(group_id, payload["index_url"], payload.get("_credentials"), revision=payload["expected_revision"],
                                 proxy_url=payload.get("proxy_url"), proxy_credentials=payload.get("proxy_credentials"))
        except ValueError:
            return _bad_request("代理配置无效")
        except (SourceGroup.DoesNotExist, Mirror.DoesNotExist):
            return _not_found()
        except StaleRevision:
            return _conflict("配置版本冲突，请刷新后重试", group_id, None)
        _audit("package_proxy.mirror.update", actor=_actor(request), target=str(mirror.pk))
        return api_success(data={"has_credentials": mirror.has_credentials})


class MatchView(APIView):
    """包名到源组的匹配解析。"""

    @api_permission(PERM_READ)
    @_handle_view_errors
    def post(self, request):
        """解析包名所属源组（返回组 ID 与名称）。"""
        body = _body(request)
        try:
            ser.reject_unknown(body, {"package"})
            name = ser.require_str(body, "package", max_length=200)
            resolution = policy_svc.resolve_group_for_package(name)
        except ValueError as exc:
            return _bad_request(str(exc))
        return api_success(data={"group_id": resolution.group.group_id, "name": resolution.group.name})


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
            for r in _page(rules, request)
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
            for o in _page(origins, request)
        ]
        return api_success(data=rows)

    @api_permission(PERM_CONFIGURE)
    @_handle_view_errors
    def post(self, request: Request) -> Response:
        """登记直链。"""
        body = _body(request)
        payload = _validated(ser.parse_origin_input, body)
        group = SourceGroup.objects.filter(group_id=payload.get("group_id", "")).first()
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
        _audit("package_proxy.origin.upsert", actor=_actor(request), target=str(origin.pk))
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
        if "targets" in payload:
            actor = _actor(request)
            prefix = "batch:" + hashlib.sha256(payload["idempotency_key"].encode()).hexdigest() + ":"
            try:
                with transaction.atomic():
                    # 批次重试不得增加、移除或更换原有目标，子任务沿用既有幂等校验。
                    existing = PreheatJob.objects.filter(idempotency_key__startswith=prefix).count()
                    if existing not in (0, len(payload["targets"])):
                        raise PreheatError("幂等键已存在且目标数量不同")
                    results = []
                    for index, target in enumerate(payload["targets"]):
                        job, created = preheats.create_preheat_job(
                            requested_by=actor, requirements_text=payload["requirements_text"],
                            idempotency_key=f"{prefix}{index}", group_id=payload.get("group_id") or None,
                            project_id=payload.get("project_id", ""), target=target,
                        )
                        results.append({"job_id": str(job.id), "status": job.status, "created": created})
                        _audit("package_proxy.preheat.create" if created else "package_proxy.preheat.replay",
                               actor=actor, target=str(job.id))
            except (ValueError, PreheatError) as exc:
                return _bad_request(str(exc))
            return api_success(data={"jobs": results})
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
        jobs = summary_query().order_by("-created_at", "-pk")
        status_filter = request.query_params.get("status")
        if status_filter:
            jobs = jobs.filter(status=status_filter)
        page = list(_page(jobs, request))
        names = requester_names(page)
        rows = [job_summary(j, requester_name=names.get(j.requested_by, "")) for j in page]
        response = api_success(data=rows)
        response["Cache-Control"] = "no-store, private"
        return response


class PreheatDetailView(APIView):
    """预热任务详情与生命周期操作。"""

    @api_permission(PERM_READ)
    def get(self, request: Request, job_id: str) -> Response:
        """任务详情（逐条目进度）。"""
        job = summary_query().filter(pk=job_id).first()
        if job is None:
            return _not_found()
        response = api_success(data=job_summary(job, detail=True, requester_name=requester_names([job]).get(job.requested_by, "")))
        response["Cache-Control"] = "no-store, private"
        return response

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
            job.refresh_from_db(fields=["status"])
            return api_success(data={"accepted": accepted, "status": job.status})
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
        if payload["holder_kind"] != "admin":
            return _bad_request("管理接口只能创建当前账户的锁")
        try:
            lock = locks_svc.lock_artifact(artifact, holder_kind="admin", holder_id=holder_id)
        except LockError as exc:
            return _bad_request(str(exc))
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
    """手动触发清理（幂等；敏感写操作）。

    S3 对象删除是逐对象网络往返，禁止在 HTTP 请求内同步执行：
    请求只入队清理任务并返回受理事实，实际清理由 Worker 执行，
    结果经用量统计与审计可见。
    """

    @api_permission(PERM_CLEANUP)
    @_handle_view_errors
    def post(self, request: Request) -> Response:
        """入队一轮 LRU 清理（异步受理）。"""
        body = _body(request)
        try:
            ser.reject_unknown(body, {"target_free_bytes"})
        except ser.ValidationError as exc:
            raise _HandledValidationError(str(exc)) from exc
        target = body.get("target_free_bytes", 0)
        if not isinstance(request.data, dict) or type(target) is not int or not 0 <= target < 2**53:
            return _bad_request("target_free_bytes 必须是非负整数")
        from src.apps.core.guard.contracts import GuardError
        from ..services.cleanup import request_cleanup
        from rest_framework.exceptions import PermissionDenied

        actor = _actor(request)
        try:
            result = request_cleanup(int(actor), target, request.headers.get("X-Guard-Receipt", ""))
        except GuardError as exc:
            raise PermissionDenied("操作未获授权或确认已失效") from exc
        except Exception as exc:  # noqa: BLE001 - 入队失败如实报错，不伪装受理
            return _bad_request(f"清理任务入队失败: {type(exc).__name__}")
        _audit("package_proxy.cleanup", actor=actor, target=f"requested={target}")
        return api_success(data=result)

    @api_permission(PERM_CLEANUP)
    def get(self, request):
        """凭一次性票据查询清理任务结果（pending/failed/done）。"""
        from django.core import signing
        from src.apps.workers.task_queue import TaskQueue
        from ..services.cleanup import KIND

        if set(request.query_params) != {"ticket"} or len(request.query_params.getlist("ticket")) != 1:
            return _bad_request("需要清理任务凭据")
        try:
            user, task = signing.loads(request.query_params["ticket"], salt=KIND, max_age=600)
        except signing.BadSignature:
            return _not_found()
        if str(user) != _actor(request):
            return _not_found()
        result = TaskQueue.get_result(task)
        if not result:
            return api_success(data={"status": "pending"})
        if result.get("status") != "ok":
            return api_success(data={"status": "failed"})
        data = result["result"]
        return api_success(data={"status": "done", "evicted": data["evicted"],
                                 "freed_bytes": data["freed_bytes"], "failed_skipped": data["failed_skipped"]})


class ArtifactsView(APIView):
    """已就绪缓存文件列表（标注当前用户的锁）。"""

    @api_permission(PERM_READ)
    def get(self, request):
        """列出就绪产物，支持文件名搜索与分页。"""
        from django.db.models import Exists, OuterRef

        rows = Artifact.objects.filter(status=Artifact.STATUS_READY).annotate(
            mine=Exists(ArtifactLock.objects.filter(
                artifact_id=OuterRef("pk"), holder_kind="admin", holder_id=_actor(request)
            )),
        ).order_by("-last_accessed_at", "pk")
        query = request.query_params.get("q", "").strip()
        if query:
            rows = rows.filter(original_filename__icontains=query[:400])
        page = list(_page(rows, request))
        holders = {}
        for artifact_id, owner in ArtifactLock.objects.filter(
                artifact_id__in=[a.pk for a in page], holder_kind="plugin"
        ).values_list("artifact_id", "holder_id"):
            holders.setdefault(artifact_id, set()).add(owner.partition(":preheat:")[0])
        names = plugin_display_names({pid for ids in holders.values() for pid in ids})
        return api_success(data=[
            {"id": str(a.pk), "filename": a.original_filename, "size": a.size_bytes,
             "locked": a.mine, "locked_by_plugins": sorted(holders.get(a.pk, ())),
             "locked_by_plugin_names": [names[pid] for pid in sorted(holders.get(a.pk, ()))]}
            for a in page
        ])


class UsageView(APIView):
    """用量与命中统计。"""

    @api_permission(PERM_READ)
    def get(self, request: Request) -> Response:
        """缓存用量概览。"""
        total = maintenance.current_usage_bytes()
        policy = CachePolicy.load()
        ready_count = Artifact.objects.filter(status=Artifact.STATUS_READY).count()
        fetching_count = Artifact.objects.filter(status=Artifact.STATUS_FETCHING).count()
        locked_count = ArtifactLock.objects.values("artifact_id").distinct().count()
        return api_success(data={
            "used_bytes": total,
            "max_cache_bytes": policy.max_cache_bytes,
            "ready_files": ready_count,
            "fetching_files": fetching_count,
            "locked_files": locked_count,
            "lru_eviction_enabled": policy.lru_eviction_enabled,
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
    """从请求中提取当前用户 ID 字符串；未认证时拒绝。

    Raises:
        PermissionDenied: 请求未携带有效用户身份。
    """
    from rest_framework.exceptions import PermissionDenied
    from src.util.requestUtils import get_user_id_from_request

    user_id = get_user_id_from_request(request)
    if not user_id:
        raise PermissionDenied()
    return str(user_id)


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
