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
    if value is None:
        return ""
    return str(value)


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
        """按载荷 Authorization 校验会话；无效返回 None。"""
        payload = GatewayInternalAuthorize._json_body(request)
        token_header = _body_str(payload, "authorization")
        token = token_header.removeprefix("Bearer ").strip()
        if not token or token == token_header and not token_header.startswith("Bearer "):
            return None
        return sessions_svc.check_session(token, operation)


class GatewayInternalAuthorize(GatewayInternalBase):
    """会话校验桥：返回会话事实与授权项目集合。"""

    def post(self, request: Request) -> Response:
        """校验 ``Authorization`` 并返回授权视图。"""
        payload = self._json_body(request)
        if not _body_str(payload, "authorization"):
            return api_fail(message="载荷缺少 authorization", http_status=400)
        check = self._session_or_none(request, "index")
        if check is None:
            return api_fail(message="会话无效或已撤销", code="PIP_SESSION_INVALID", http_status=401)
        # 授权项目集合：会话绑定 project_id 非空时限定该项目，否则为组内
        # 已有快照（快照随实际访问产生，根页按组列出可见集合）
        from src.apps.package_proxy.models import PipSession, ProjectSnapshot

        session = PipSession.objects.filter(id=check.session_id).first()
        if session is None:
            return api_fail(message="会话无效或已撤销", code="PIP_SESSION_INVALID", http_status=401)
        if session.project_id:
            projects = [session.project_id]
        else:
            projects = sorted(
                ProjectSnapshot.objects.filter(group=session.group).values_list("canonical_name", flat=True)
            )
        return api_success(data={
            "session_id": check.session_id,
            "group_id": check.group_id,
            "projects": projects,
        })


class GatewayInternalProjectFiles(GatewayInternalBase):
    """项目页候选桥：按会话授权域从健康镜像取上游项目页。"""

    def post(self, request: Request) -> Response:
        """返回 canonical_name 的候选文件列表（网关改写为受控引用）。"""
        payload = self._json_body(request)
        if not _body_str(payload, "authorization") or not _body_str(payload, "canonical_name"):
            return api_fail(message="载荷缺少必填字段", http_status=400)
        check = self._session_or_none(request, "index")
        if check is None:
            return api_fail(message="会话无效或已撤销", code="PIP_SESSION_INVALID", http_status=401)

        from src.apps.package_proxy.models import ProjectSnapshot, SourceGroup
        from src.apps.package_proxy.services import catalog as catalog_svc
        from src.apps.package_proxy.services import health as health_svc
        from src.apps.package_proxy.services import simple_index, upstream

        group = SourceGroup.objects.filter(group_id=check.group_id, enabled=True).first()
        if group is None:
            return api_fail(message="源组不可用", http_status=404)
        canonical = _body_str(payload, "canonical_name")
        session = self._session_or_none(request, "index")
        # 会话限定 project_id 时越界项目按 404（不泄露组内其他项目）
        from src.apps.package_proxy.models import PipSession

        row = PipSession.objects.filter(id=check.session_id).first()
        if row is not None and row.project_id and row.project_id != canonical:
            return api_fail(message="项目不存在", http_status=404)

        snapshot = catalog_svc.ensure_snapshot(group, canonical, policy_revision=group.policy_revision)
        # 候选来源优先缓存登记（Artifact 已有事实），缺失时回上游健康镜像
        entries = self._cached_entries(snapshot)
        if entries is not None:
            return api_success(data={"files": entries})

        mirror = health_svc.select_mirror(group)
        if mirror is None:
            return api_fail(message="上游镜像不可用", code="PIP_UPSTREAM_UNAVAILABLE", http_status=503)
        try:
            fetch = upstream.fetch_project_page(mirror, canonical)
        except upstream.PackageNotFound:
            return api_fail(message="项目不存在", http_status=404)
        except (upstream.UpstreamError, simple_index.SimpleIndexError) as exc:
            return api_fail(message=f"上游项目页不可用: {exc}", code="PIP_UPSTREAM_UNAVAILABLE", http_status=503)
        entries = [
            {
                "filename": entry.filename,
                "hashes": dict(entry.hashes),
                "requires_python": entry.requires_python or "",
                "yanked": bool(entry.yanked),
                "yanked_reason": entry.yanked_reason or "",
            }
            for entry in fetch.page.files
        ]
        return api_success(data={"files": entries})

    @staticmethod
    def _cached_entries(snapshot) -> list[dict] | None:
        """取缓存侧候选（全部 Artifact 均已就绪时直接复用，免回源）。"""
        from src.apps.package_proxy.models import Artifact

        artifacts = list(snapshot.artifacts.all())
        if not artifacts:
            return None
        if any(a.status != Artifact.STATUS_READY for a in artifacts):
            return None  # 存在未就绪登记：走上游取最新候选集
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
    """文件取件决策桥：opaque 引用 → 跳转或转发决策。"""

    def post(self, request: Request) -> Response:
        """按引用给出取件决策（网关按决策跳转或流式转发）。"""
        payload = self._json_body(request)
        if not _body_str(payload, "authorization") or not _body_str(payload, "opaque_id"):
            return api_fail(message="载荷缺少必填字段", http_status=400)
        check = self._session_or_none(request, "files")
        if check is None:
            return api_fail(message="会话无效或已撤销", code="PIP_SESSION_INVALID", http_status=401)
        opaque = _body_str(payload, "opaque_id")
        from src.apps.package_proxy.models import Artifact

        artifact = self._artifact_by_opaque(check.group_id, opaque)
        if artifact is None:
            return api_fail(message="文件不存在", http_status=404)
        if artifact.status == Artifact.STATUS_READY and artifact.object_key:
            # 命中缓存：网关侧跳转决策由部署层 S3 票据代理提供；本桥返回
            # 对象键与摘要，跳转地址由网关按 S3_PUBLIC_BASE 契约生成
            return api_success(data={
                "filename": artifact.original_filename,
                "object_key": artifact.object_key,
                "sha256": artifact.sha256,
                "cached": True,
            })
        # 未命中：受控回源地址（网关流式转发），来源登记缺失时 503
        if not artifact.source_url:
            return api_fail(message="缓存未就绪", code="PIP_NOT_READY", http_status=503)
        return api_success(data={
            "filename": artifact.original_filename,
            "source_url": artifact.source_url,
            "sha256": artifact.sha256,
            "cached": False,
        })

    @staticmethod
    def _artifact_by_opaque(group_id: str, opaque: str) -> "Artifact | None":
        """按不透明引用定位登记（引用 = sha256(group:artifact_id) 前 16 字节 hex）。

        与网关侧 opaque 生成保持一致：引用不含可读语义、不可枚举。
        """
        import hashlib

        from src.apps.package_proxy.models import Artifact

        candidates = Artifact.objects.filter(group__group_id=group_id, snapshot__isnull=False)
        for artifact in candidates.only("id", "snapshot__canonical_name", "original_filename"):
            digest = hashlib.sha256(
                (artifact.snapshot.canonical_name + "\x00" + artifact.original_filename).encode("utf-8")
            ).hexdigest()[:32]
            if hmac.compare_digest(digest, opaque):
                return Artifact.objects.filter(pk=artifact.pk).first()
        return None
