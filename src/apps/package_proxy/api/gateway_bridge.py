"""pip 中央代理网关内部桥视图（T17）。

Go 网关（pipproxy 包）不直连业务数据库：会话校验、项目页候选与
文件取件决策由本模块经 Panel 内部 HTTP 接口提供，鉴权统一走
``X-Tenon-Gateway-Secret``（与 node PKI 内部端点同一惯例）。

约束：
- 令牌本体只进 ``Authorization`` 值，不落日志、不回显；
- 会话逐次校验（网关短缓存不得放大撤销窗口）；
- opaque 引用不可枚举：未知引用与无权引用统一 404；
- 未配置网关密钥时全部拒绝（fail-closed）。
"""

from __future__ import annotations

import hmac
import os

from django.http import HttpRequest
from rest_framework.views import APIView
from rest_framework.request import Request
from rest_framework.response import Response

from src.apps.package_proxy.services import sessions as sessions_svc
from src.util.response_serializers import api_fail, api_success

_GATEWAY_SECRET_HEADER = "HTTP_X_TENON_GATEWAY_SECRET"
_GATEWAY_SECRET_ENV = "TENON_GATEWAY_INTERNAL_SECRET"


def _gateway_secret_ok(request: HttpRequest) -> bool:
    """校验网关内部密钥（常数时间比较；未配置即拒绝）。"""
    expected = str(os.getenv(_GATEWAY_SECRET_ENV) or "")
    if not expected:
        return False
    actual = str(request.META.get(_GATEWAY_SECRET_HEADER) or "")
    return bool(actual) and hmac.compare_digest(actual, expected)


def _body_str(payload: dict, key: str) -> str:
    """取必填字符串字段（类型校验；缺失返回空串由调用方拒绝）。"""
    value = payload.get(key)
    return value if isinstance(value, str) else ""


class GatewayInternalBase(APIView):
    """内部端点公共基类：只接受网关密钥持有方。"""

    authentication_classes: tuple = ()
    permission_classes: tuple = ()

    def dispatch(self, request: HttpRequest, *args, **kwargs) -> Response:  # type: ignore[override]
        """先过网关密钥，再进子类逻辑。"""
        if not _gateway_secret_ok(request):
            return api_fail(message="网关内部身份校验失败", code="GATEWAY_AUTH_FAILED", http_status=403)
        return super().dispatch(request, *args, **kwargs)

    @staticmethod
    def _json_body(request: Request) -> dict:
        """读取 JSON 载荷（畸形按空处理，由必填校验拒绝）。"""
        try:
            data = request.data
        except Exception:  # noqa: BLE001 - 框架解析失败的统一降级为 400
            return {}
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _session_or_none(request: Request, operation: str) -> "sessions_svc.SessionCheck | None":
        """按载荷 Authorization 校验会话；无效返回 None。

        支持两种凭证形态（执行端依据各自生态稳定可用）：
        - ``Bearer <token>``：显式头形态；
        - ``Basic base64(pip:<token>)``：pip netrc 形态（pip 对 Basic
          自动携带，用户名固定 pip，密码为会话令牌）。
        """
        import base64
        import binascii

        payload = GatewayInternalAuthorize._json_body(request)
        token_header = _body_str(payload, "authorization")
        token = token_header.removeprefix("Bearer ").strip()
        if not token or token == token_header and not token_header.startswith("Bearer "):
            basic_part = token_header.removeprefix("Basic ").strip()
            if not basic_part or not token_header.startswith("Basic "):
                return None
            try:
                decoded = base64.b64decode(basic_part, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError):
                return None
            username, _, password = decoded.partition(":")
            if username != "pip" or not password:
                return None
            token = password
        return sessions_svc.check_session(token, operation)


class GatewayInternalAuthorize(GatewayInternalBase):
    """会话校验桥：返回会话事实与授权项目集合。"""

    def post(self, request: Request) -> Response:
        """校验 ``Authorization`` 并返回授权视图。"""
        payload = self._json_body(request)
        if set(payload) != {"authorization"} or not _body_str(payload, "authorization"):
            return api_fail(message="载荷缺少 authorization", http_status=400)
        check = self._session_or_none(request, "index")
        if check is None:
            return api_fail(message="会话无效或已撤销", code="PIP_SESSION_INVALID", http_status=401)
        # 授权项目集合：会话绑定 project_id 非空时限定该项目（严格），
        # 否则组内全可见（group_scoped=true，冷缓存首访新项目不因快照
        # 尚未产生被拒；根页仍按已有快照列出）
        from src.apps.package_proxy.models import PipSession, ProjectSnapshot

        session = PipSession.objects.filter(id=check.session_id).first()
        if session is None:
            return api_fail(message="会话无效或已撤销", code="PIP_SESSION_INVALID", http_status=401)
        if session.project_id:
            return api_success(data={
                "session_id": check.session_id,
                "group_id": check.group_id,
                "projects": [session.project_id],
                "group_scoped": False,
            })
        projects = sorted(
            ProjectSnapshot.objects.filter(group=session.group).values_list("canonical_name", flat=True)
        )
        return api_success(data={
            "session_id": check.session_id,
            "group_id": check.group_id,
            "projects": projects,
            "group_scoped": True,
        })


class GatewayInternalProjectFiles(GatewayInternalBase):
    """项目页候选桥：按会话授权域从健康镜像取上游项目页。"""

    def post(self, request: Request) -> Response:
        """返回 canonical_name 的候选文件列表（网关改写为受控引用）。"""
        payload = self._json_body(request)
        import re
        if (set(payload) != {"authorization", "canonical_name"} or not _body_str(payload, "authorization")
                or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,198}[a-z0-9])?", _body_str(payload, "canonical_name"))):
            return api_fail(message="载荷缺少必填字段", http_status=400)
        check = self._session_or_none(request, "index")
        if check is None:
            return api_fail(message="会话无效或已撤销", code="PIP_SESSION_INVALID", http_status=401)

        from src.apps.package_proxy.models import SourceGroup
        from src.apps.package_proxy.services import catalog as catalog_svc
        from src.apps.package_proxy.services import index_refresh

        group = SourceGroup.objects.filter(group_id=check.group_id, enabled=True).first()
        if group is None:
            return api_fail(message="源组不可用", http_status=404)
        canonical = _body_str(payload, "canonical_name")
        # 会话限定 project_id 时越界项目按 404（不泄露组内其他项目）
        from src.apps.package_proxy.models import PipSession

        row = PipSession.objects.filter(id=check.session_id).first()
        if row is not None and row.project_id and row.project_id != canonical:
            return api_fail(message="项目不存在", http_status=404)

        snapshot = catalog_svc.ensure_snapshot(group, canonical, policy_revision=group.policy_revision)
        result = index_refresh.lookup(snapshot, group.policy_revision)
        if "pending" in result or "files" in result:
            return api_success(data=result)
        if "missing" in result:
            return api_fail(message="项目不存在", http_status=404)
        cached = self._cached_entries(snapshot)
        if cached is not None:
            return api_success(data={"files": cached})
        return api_fail(message="上游镜像不可用", code="PIP_UPSTREAM_UNAVAILABLE", http_status=503)

    @staticmethod
    def _cached_entries(snapshot) -> list[dict] | None:
        """取缓存侧就绪候选（上游不可达时的离线回落）。"""
        from src.apps.package_proxy.models import Artifact

        artifacts = list(snapshot.artifacts.filter(status=Artifact.STATUS_READY))
        if not artifacts:
            return None
        return [
            {
                "filename": a.original_filename,
                "hashes": {"sha256": a.sha256} if a.sha256 else {},
                "requires_python": "",
                "yanked": False,
                "yanked_reason": "",
            }
            for a in artifacts
        ]


class GatewayInternalResolveFile(GatewayInternalBase):
    """返回一个已提交分块或最终签名对象；本端点绝不直接拉取包字节。"""

    def post(self, request: Request) -> Response:
        """处理文件解析请求：按不透明标识定位制品，按缓存状态返回分块或签名对象信息。

        Args:
            request: HTTP 请求（JSON 体携带 opaque_id、offset、authorization 等字段）。

        Returns:
            统一响应结构；成功时携带 chunk_url / source_url / cached_url 或流信息。
        """
        import hashlib
        from django.db import transaction
        from django.utils import timezone
        from src.apps.package_proxy.models import Artifact, PipSession
        from src.apps.package_proxy.services import catalog, streams
        from src.apps.workers.task_queue import TaskQueue
        from src.util.s3Utils import get_s3_bucket, get_s3_client, get_s3_presign_client

        payload = self._json_body(request)
        offset = payload.get("offset", 0)
        opaque = payload.get("opaque_id")
        name = payload.get("filename")
        if (set(payload) - {"opaque_id", "authorization", "offset", "filename"}
                or type(offset) is not int or not 0 <= offset <= streams.MAX_BYTES
                or offset % streams.PART_SIZE or not isinstance(opaque, str) or not opaque or not payload.get("authorization")
                or (name is not None and (not isinstance(name, str) or not name))):
            return api_fail(message="文件请求无效", http_status=400)
        check = self._session_or_none(request, "files")
        if check is None:
            return api_fail(message="会话已失效", http_status=401)
        rows = Artifact.objects.select_related("group", "snapshot").filter(
            group__group_id=check.group_id, group__enabled=True
        )
        if name:
            rows = rows.filter(original_filename=name)
        scope = PipSession.objects.get(pk=check.session_id).project_id
        if scope:
            rows = rows.filter(snapshot__canonical_name=scope)
        artifact = next((a for a in rows.iterator() if hashlib.sha256(
            (a.snapshot.canonical_name + "\x00" + a.original_filename).encode()
        ).hexdigest()[:32] == opaque), None)
        if artifact is None:
            return api_fail(message="文件不存在", http_status=404)
        data = {"filename": artifact.original_filename, "sha256": artifact.sha256, "cached": False}
        now = timezone.now()
        from src.apps.s3_storage.state import current_mode
        if current_mode().use_local:
            return self._fallback(artifact, data)
        if artifact.status == Artifact.STATUS_READY:
            if not Artifact.objects.filter(pk=artifact.pk, status=Artifact.STATUS_READY,
                                           download_generation=artifact.download_generation).update(
                read_until=now + streams.READ_WINDOW, last_accessed_at=now
            ):
                return api_fail(message="文件正在清理", http_status=503)
            # 工作区没有任意对象存储出口；始终由既有中央网关转发文件。
            direct = (not offset and not check.task_id.startswith("runtime-pip:")
                      and os.environ.get("TENON_PIP_PROXY_DIRECT_DOWNLOAD", "").lower() in {"1", "true", "yes"})
            client = get_s3_presign_client() if direct else get_s3_client()
            url = client.presigned_get_object(
                get_s3_bucket(), artifact.object_key, expires=timezone.timedelta(minutes=10)
            )
            field = "cached_url" if direct or offset else "source_url"
            return api_success(data={**data, "cached": True, field: url})
        last = artifact.attempts.order_by("-generation").first()
        if last and last.result == "failed" and last.finished_at and now - last.finished_at < timezone.timedelta(seconds=15):
            from src.apps.package_proxy.models import CachePolicy
            if last.failure_reason == "unavailable" or (
                last.failure_reason == "capacity" and CachePolicy.load().online_fallback_on_full
            ):
                return self._fallback(artifact, data)
            return api_fail(message="文件下载失败", http_status=503)
        if not artifact.source_url:
            return api_fail(message="没有可用的来源", http_status=503)
        try:
            claim = catalog.claim_download(artifact, holder="online")
        except catalog.CatalogError:
            return api_fail(message="文件暂不可用", http_status=503)
        if claim and not claim.already_ready:
            attempt = claim.attempt
            def enqueue():
                """事务提交后入队流式下载任务；入队失败时标记尝试失败并重新抛出。"""
                try:
                    TaskQueue.enqueue("package_download", "package_proxy:stream", {"attempt_id": str(attempt.pk)},
                                      idempotency_key=f"pip-stream:{attempt.pk}")
                except Exception:
                    catalog.fail_attempt(artifact, generation=claim.generation, reason="enqueue")
                    raise
            transaction.on_commit(enqueue)
        else:
            attempt = artifact.attempts.order_by("-generation").first()
        if attempt is None:
            return api_fail(message="下载状态已变化", http_status=503)
        data["stream"] = streams.channel(attempt)
        if attempt.available_bytes > offset:
            number = offset // streams.PART_SIZE
            data["chunk_url"] = get_s3_client().presigned_get_object(
                get_s3_bucket(), streams.part_key(attempt, number), expires=timezone.timedelta(minutes=5)
            )
        return api_success(data=data)

    @staticmethod
    def _fallback(artifact, data):
        """上游直连回落：校验来源授权后返回 source_url（对象存储不可用时使用）。"""
        if not artifact.source_url or not artifact.sha256:
            return api_fail(message="上游文件无法校验", http_status=503)
        from src.apps.package_proxy.services import upstream
        from urllib.parse import urlsplit
        source = urlsplit(artifact.source_url)
        hosts = upstream._host_set(artifact.group.file_hosts) | upstream._host_set(artifact.group.index_hosts)
        origin = artifact.group.allowed_origins.filter(url=artifact.source_url).first()
        allowed = origin.enabled if origin else source.netloc.lower() in hosts
        if not allowed or source.username or source.password or source.scheme != "https":
            return api_fail(message="文件来源未授权", http_status=403)
        return api_success(data={**data, "source_url": artifact.source_url})
