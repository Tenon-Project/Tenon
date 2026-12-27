"""节点诊断包服务：诊断任务创建、采集下发、制品上传校验与过期回收。"""

from __future__ import annotations

import hmac
import re
import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.db import models, transaction
from django.utils import timezone

from src.apps.node_manager.models import DiagnosticArtifact, Node, Node_BaseInfo, NodeDiagnosticJob
from src.apps.node_manager.rpc import default_diagnostics_rpc, default_file_rpc
from src.apps.node_manager.services.node_retention import diagnostic_retention_days
from src.util.s3Utils import (
    absolute_url,
    calculate_s3_object_digest,
    copy_s3_object,
    delete_file_from_s3,
    get_s3_object_info,
    get_presigned_put_url,
)


TEMPLATES = frozenset({"offline", "disk", "network", "time", "docker", "gpu", "update", "service", "agent"})
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
MAX_ARTIFACT_BYTES = 10 * 1024 * 1024
DIAGNOSTIC_EXECUTION_TIMEOUT = timedelta(minutes=30)
# 必须覆盖 Node ArtifactUploadService 的 UPLOAD_TIMEOUT_SECONDS；由跨仓回归防止漂移。
DIAGNOSTIC_UPLOAD_COMPLETION_WINDOW = timedelta(seconds=1800)
DIAGNOSTIC_UPLOAD_CLEANUP_GRACE = timedelta(seconds=60)
_ARTIFACT_RESULT_FIELDS = frozenset({
    "request_id", "status", "checksum_hex", "size_bytes", "error", "completed_at",
})
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class DiagnosticError(Exception):
    """诊断流程业务异常，携带错误码、消息与 HTTP 状态码。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """初始化异常并记录错误码、消息与 HTTP 状态码。"""
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


@dataclass(frozen=True)
class DiagnosticJobRequest:
    """诊断任务创建请求：目标节点、诊断模板与幂等键。"""

    node_uuid: str
    template: str
    idempotency_key: str


def job_to_dict(job: NodeDiagnosticJob) -> dict[str, object]:
    """把诊断任务模型转换为 API 响应字典。

    Args:
        job: 诊断任务模型对象。

    Returns:
        任务响应字典，含任务标识、状态、时间与制品摘要信息。
    """
    artifact = getattr(job, "artifact", None)
    return {"job_id": str(job.job_id), "node_uuid": str(job.node_id), "template": job.template, "status": job.status,
            "redaction_version": job.redaction_version, "error_code": job.error_code, "error_message": job.error_message,
            "created_at": job.created_at, "started_at": job.started_at, "completed_at": job.completed_at,
            "execution_deadline_at": job.execution_deadline_at, "expires_at": job.expires_at,
            "artifact_id": str(artifact.artifact_id) if artifact else "", "size_bytes": artifact.size_bytes if artifact else 0}


class NodeDiagnosticService:
    """节点诊断服务：任务生命周期管理、采集下发、制品上传校验与过期回收。"""

    @classmethod
    def create(cls, request: DiagnosticJobRequest, *, actor) -> NodeDiagnosticJob:
        """校验请求并创建诊断任务；同幂等键重复请求复用既有任务。

        Args:
            request: 诊断任务创建请求。
            actor: 发起请求的用户。

        Returns:
            新建或复用的诊断任务。

        Raises:
            DiagnosticError: 请求非法、节点不存在、节点离线、节点协议
                不支持，或幂等键被用于不同诊断模板。
        """
        if request.template not in TEMPLATES or not IDEMPOTENCY_RE.fullmatch(request.idempotency_key):
            raise DiagnosticError("DIAGNOSTIC_REQUEST_INVALID", "诊断请求非法")
        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=request.node_uuid).first()
            if node is None:
                raise DiagnosticError("NODE_NOT_FOUND", "节点不存在", 404)
            if not Node_BaseInfo.objects.filter(node=node, online=True).exists():
                raise DiagnosticError("NODE_OFFLINE", "节点当前离线，无法采集诊断包", 409)
            if node.protocol_version < 14:
                raise DiagnosticError("NODE_PROTOCOL_UNSUPPORTED", "节点 Agent 不支持当前诊断采集协议", 409)
            existing = NodeDiagnosticJob.objects.filter(node=node, requested_by=actor, idempotency_key=request.idempotency_key).first()
            if existing:
                if existing.template != request.template:
                    raise DiagnosticError("IDEMPOTENCY_KEY_CONFLICT", "幂等键已用于不同诊断模板", 409)
                return existing
            now = timezone.now()
            job = NodeDiagnosticJob.objects.create(node=node, requested_by=actor, request_id=uuid.uuid4(), idempotency_key=request.idempotency_key,
                template=request.template, status=NodeDiagnosticJob.Status.PENDING,
                execution_deadline_at=now + DIAGNOSTIC_EXECUTION_TIMEOUT,
                expires_at=now + timedelta(days=diagnostic_retention_days()))
            transaction.on_commit(lambda: cls.dispatch(str(job.job_id)))
            transaction.on_commit(lambda: cls._audit(str(job.job_id), "submitted"))
        return job

    @staticmethod
    def _audit(job_id: str, phase: str) -> None:
        """为诊断任务的指定阶段写入审计记录。

        Args:
            job_id: 诊断任务 ID；任务不存在时直接返回。
            phase: 审计阶段标识（如 submitted、failed、timed_out）。
        """
        job = NodeDiagnosticJob.objects.select_related("node").filter(job_id=job_id).first()
        if job is None: return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(action_id="node_manager.diagnostic_package", actor=job.requested_by_id, node=job.node, target_type="node_diagnostic_job", target_id=str(job.job_id), related_node_uuid=str(job.node_id), content=f"节点诊断包 {phase}: {job.template}; 结果: {job.status}", payload={"template": job.template, "status": job.status}, idempotency_key=f"node-diagnostic:{job.job_id}:{phase}:{job.status}")

    @classmethod
    def dispatch(cls, job_id: str) -> None:
        """把待处理诊断任务置为采集中，并经诊断 RPC 下发到节点。

        Args:
            job_id: 诊断任务 ID；任务不存在或非待处理状态时直接返回。
        """
        with transaction.atomic():
            job = NodeDiagnosticJob.objects.select_for_update().filter(job_id=job_id, status=NodeDiagnosticJob.Status.PENDING).first()
            if job is None: return
            job.status, job.started_at = NodeDiagnosticJob.Status.COLLECTING, timezone.now()
            job.save(update_fields=["status", "started_at"])
        try:
            res = default_diagnostics_rpc.collect_diagnostic(
                str(job.node_id),
                request_id=str(job.request_id),
                template=job.template,
                actor_user_id=job.requested_by_id,
            )
            cls.handle_collection_result(str(job.node_id), res)
        except Exception:
            NodeDiagnosticJob.objects.filter(job_id=job_id, status=NodeDiagnosticJob.Status.COLLECTING).update(status="failed", completed_at=timezone.now(), error_code="DISPATCH_FAILED", error_message="诊断采集下发失败")

    @classmethod
    def handle_collection_result(cls, node_uuid: str, data: dict) -> None:
        """处理节点采集结果回包：失败则标记任务失败，成功则登记 staging 制品并进入上传流程。

        Args:
            node_uuid: 节点 UUID。
            data: 节点采集结果回包字典。
        """
        request_id = data.get("request_id")
        with transaction.atomic():
            job = NodeDiagnosticJob.objects.select_for_update().filter(node_id=node_uuid, request_id=request_id, status=NodeDiagnosticJob.Status.COLLECTING).first()
            if job is None: return
            if not data.get("ok"):
                job.status, job.completed_at, job.error_code, job.error_message = "failed", timezone.now(), str(data.get("error_code") or "DIAGNOSTIC_FAILED")[:64], str(data.get("error") or "诊断采集失败")[:512]
                job.save(update_fields=["status", "completed_at", "error_code", "error_message"]); return
            local_path, size = str(data.get("local_path") or ""), data.get("size_bytes")
            if not local_path.startswith("/") or not isinstance(size, int) or size < 1 or size > MAX_ARTIFACT_BYTES:
                job.status, job.completed_at, job.error_code, job.error_message = "failed", timezone.now(), "INVALID_NODE_RESULT", "节点诊断制品元数据非法"
                job.save(update_fields=["status", "completed_at", "error_code", "error_message"]); return
            upload_id = uuid.uuid4()
            # Node 只能写入 staging key。独立 Worker 校验后复制到没有任何
            # 预签名写权限的 verified key，避免校验完成后被原 URL 覆写。
            object_key = f"node-diagnostics/staging/{job.node_id}/{job.job_id}.tar.gz"
            DiagnosticArtifact.objects.create(job=job, object_key=object_key)
            job.status, job.upload_request_id = NodeDiagnosticJob.Status.UPLOADING, upload_id
            job.save(update_fields=["status", "upload_request_id"])
            transaction.on_commit(lambda: cls.issue_upload(str(job.job_id), str(upload_id), local_path))

    @classmethod
    def issue_upload(cls, job_id: str, upload_request_id: str, local_path: str) -> None:
        """在提交后签发上传 URL 并下发节点，避免事务内调用对象存储或实时总线。"""
        job = NodeDiagnosticJob.objects.select_related("artifact").filter(
            job_id=job_id,
            upload_request_id=upload_request_id,
            status=NodeDiagnosticJob.Status.UPLOADING,
        ).first()
        if job is None:
            return
        deadline = job.execution_deadline_at
        remaining_seconds = int((deadline - timezone.now()).total_seconds()) if deadline is not None else 0
        if remaining_seconds < 1:
            with transaction.atomic():
                current = NodeDiagnosticJob.objects.select_for_update().filter(
                    job_id=job_id, upload_request_id=upload_request_id, status=NodeDiagnosticJob.Status.UPLOADING,
                ).first()
                if current is not None:
                    DiagnosticArtifact.objects.filter(job=current).delete()
                    current.status = NodeDiagnosticJob.Status.FAILED
                    current.completed_at = timezone.now()
                    current.error_code = "AGENT_TIMEOUT"
                    current.error_message = "诊断采集已超过执行时限，未签发上传授权"
                    current.save(update_fields=["status", "completed_at", "error_code", "error_message"])
                    transaction.on_commit(lambda: cls._audit(job_id, "timed_out"))
            return
        authorization_expires_at = timezone.now() + timedelta(seconds=min(1800, remaining_seconds))
        # 该 URL 经 NodeCommandBus 派发到节点独立进程消费，降级本地的票据
        # 相对路径在节点侧无法解析面，须绝对化（与 file_manager 下载出口口径一致）。
        url = absolute_url(get_presigned_put_url(job.artifact.object_key, expires=min(1800, remaining_seconds)))
        if not url:
            NodeDiagnosticJob.objects.filter(
                job_id=job_id,
                upload_request_id=upload_request_id,
                status=NodeDiagnosticJob.Status.UPLOADING,
            ).update(
                status=NodeDiagnosticJob.Status.FAILED,
                completed_at=timezone.now(),
                error_code="PRESIGN_FAILED",
                error_message="诊断制品上传授权失败",
            )
            return
        updated = NodeDiagnosticJob.objects.filter(
            job_id=job_id,
            upload_request_id=upload_request_id,
            status=NodeDiagnosticJob.Status.UPLOADING,
            execution_deadline_at__gt=timezone.now(),
        ).update(upload_authorization_expires_at=authorization_expires_at)
        if not updated:
            return
        try:
            resp = default_file_rpc.artifact_upload(
                str(job.node_id),
                request_id=upload_request_id,
                local_path=local_path,
                presigned_url=url,
                headers={},
                max_size_bytes=MAX_ARTIFACT_BYTES,
                checksum_algo="sha256",
                actor_user_id=job.requested_by_id,
            )
            if resp.accepted:
                return
            if hasattr(cls, "handle_upload_result"):
                cls.handle_upload_result(
                    str(job.node_id),
                    {
                        "request_id": resp.request_id or upload_request_id,
                        "ok": False,
                        "error_code": resp.error_code or "UPLOAD_REJECTED",
                        "error": resp.error or "诊断制品上传被拒绝",
                    },
                )
        except Exception:
            NodeDiagnosticJob.objects.filter(
                job_id=job_id,
                upload_request_id=upload_request_id,
                status=NodeDiagnosticJob.Status.UPLOADING,
            ).update(
                status=NodeDiagnosticJob.Status.FAILED,
                completed_at=timezone.now(),
                error_code="UPLOAD_DISPATCH_FAILED",
                error_message="诊断制品上传下发失败",
            )

    @classmethod
    def _artifact_cleanup_not_before(cls, job: NodeDiagnosticJob, now) -> object:
        """计算 staging 制品最早可清理时间。

        Args:
            job: 诊断任务模型对象。
            now: 当前时间。

        Returns:
            不早于当前时间、上传授权到期时间加完成窗口与清理宽限之和的时间。
        """
        return max(
            now,
            (job.upload_authorization_expires_at or now)
            + DIAGNOSTIC_UPLOAD_COMPLETION_WINDOW
            + DIAGNOSTIC_UPLOAD_CLEANUP_GRACE,
        )

    @classmethod
    def _fail_upload_in_transaction(
        cls,
        job: NodeDiagnosticJob,
        *,
        error_code: str,
        error_message: str,
    ) -> None:
        """将失败上传的 staging 对象登记为可恢复的清理 tombstone。

        该方法只能在 ``transaction.atomic`` 内调用；它本身不触发 S3存储 IO，
        避免以删除失败掩盖状态转换，并给仍有效的预签名 PUT URL 留出安全窗口。
        """
        now = timezone.now()
        artifact = getattr(job, "artifact", None)
        cleanup_object_key = str(job.cleanup_object_key or "")
        cleanup_not_before_at = job.cleanup_not_before_at
        if artifact is not None:
            cleanup_object_key = artifact.object_key
            cleanup_not_before_at = cls._artifact_cleanup_not_before(job, now)
            artifact.delete()
        job.status = NodeDiagnosticJob.Status.FAILED
        job.completed_at = now
        job.error_code = str(error_code or "ARTIFACT_VERIFY_FAILED")[:64]
        job.error_message = str(error_message or "诊断制品校验失败")[:512]
        job.cleanup_object_key = cleanup_object_key
        job.cleanup_not_before_at = cleanup_not_before_at
        job.save(update_fields=[
            "status", "completed_at", "error_code", "error_message",
            "cleanup_object_key", "cleanup_not_before_at",
        ])
        transaction.on_commit(lambda job_id=str(job.job_id): cls._audit(job_id, "failed"))

    @classmethod
    def _enqueue_upload_verification(cls, job_id: str, reported_checksum_hex: str) -> None:
        """提交后入队，入队失败时把停在 verifying 的任务安全降级。"""
        try:
            from src.apps.workers.task_queue import TaskQueue

            TaskQueue.enqueue(
                queue="node-results",
                task_type="node.diagnostic_artifact.verify",
                payload={
                    "job_id": str(job_id),
                    "reported_checksum_hex": reported_checksum_hex.lower(),
                },
                idempotency_key=f"diagnostic-artifact-verify:{job_id}",
            )
        except Exception as exc:
            from src.util.logger import Log

            Log.error(
                "诊断制品独立校验任务入队失败 "
                f"job_id={job_id}: {type(exc).__name__}"
            )
            with transaction.atomic():
                job = NodeDiagnosticJob.objects.select_for_update().select_related("artifact").filter(
                    job_id=job_id,
                    status=NodeDiagnosticJob.Status.VERIFYING,
                ).first()
                if job is not None:
                    cls._fail_upload_in_transaction(
                        job,
                        error_code="VERIFY_ENQUEUE_FAILED",
                        error_message="诊断制品独立校验任务无法入队",
                    )

    @classmethod
    def _mark_verification_failed(cls, job_id: str, error_code: str, error_message: str) -> bool:
        """在事务内把校验中的任务标记为失败并登记制品清理 tombstone。

        Args:
            job_id: 诊断任务 ID。
            error_code: 失败错误码。
            error_message: 失败消息。

        Returns:
            是否存在处于校验中状态并被标记的任务。
        """
        with transaction.atomic():
            job = NodeDiagnosticJob.objects.select_for_update().select_related("artifact").filter(
                job_id=job_id,
                status=NodeDiagnosticJob.Status.VERIFYING,
            ).first()
            if job is None:
                return False
            cls._fail_upload_in_transaction(
                job,
                error_code=error_code,
                error_message=error_message,
            )
            return True

    @staticmethod
    def _verified_artifact_key(job: NodeDiagnosticJob, checksum_sha256: str) -> str:
        """按节点、任务与 SHA-256 摘要构造 verified 制品对象键。

        Args:
            job: 诊断任务模型对象。
            checksum_sha256: 制品 SHA-256 十六进制摘要。

        Returns:
            verified 目录下的制品对象键。
        """
        return (
            f"node-diagnostics/verified/{job.node_id}/{job.job_id}/"
            f"{checksum_sha256}.tar.gz"
        )

    @classmethod
    def handle_upload_result(cls, node_uuid: str, data: dict) -> bool:
        """接受节点上传回包，但绝不在 WebSocket 路径验证或信任对象元数据。"""
        if not isinstance(data, dict) or set(data) - _ARTIFACT_RESULT_FIELDS:
            return False
        request_id = data.get("request_id")
        status = data.get("status")
        if not isinstance(request_id, str) or status not in {"completed", "failed"}:
            return False
        try:
            upload_request_id = uuid.UUID(request_id)
        except (TypeError, ValueError, AttributeError):
            return False
        job = NodeDiagnosticJob.objects.filter(
            node_id=node_uuid,
            upload_request_id=upload_request_id,
            status=NodeDiagnosticJob.Status.UPLOADING,
        ).first()
        if job is None or (
            job.execution_deadline_at is not None
            and job.execution_deadline_at <= timezone.now()
        ):
            return False

        if status == "failed":
            with transaction.atomic():
                current = NodeDiagnosticJob.objects.select_for_update().select_related("artifact").filter(
                    job_id=job.job_id,
                    node_id=node_uuid,
                    upload_request_id=upload_request_id,
                    status=NodeDiagnosticJob.Status.UPLOADING,
                ).first()
                if current is None:
                    return False
                cls._fail_upload_in_transaction(
                    current,
                    error_code="UPLOAD_FAILED",
                    error_message=str(data.get("error") or "诊断制品上传失败"),
                )
                return True

        reported_checksum = data.get("checksum_hex")
        reported_size = data.get("size_bytes")
        if (
            not isinstance(reported_checksum, str)
            or not _SHA256_HEX_RE.fullmatch(reported_checksum)
            or not isinstance(reported_size, int)
            or isinstance(reported_size, bool)
            or reported_size < 1
            or reported_size > MAX_ARTIFACT_BYTES
        ):
            with transaction.atomic():
                current = NodeDiagnosticJob.objects.select_for_update().select_related("artifact").filter(
                    job_id=job.job_id,
                    node_id=node_uuid,
                    upload_request_id=upload_request_id,
                    status=NodeDiagnosticJob.Status.UPLOADING,
                ).first()
                if current is None:
                    return False
                cls._fail_upload_in_transaction(
                    current,
                    error_code="INVALID_NODE_RESULT",
                    error_message="节点诊断制品上传回包格式非法",
                )
                return True

        with transaction.atomic():
            current = NodeDiagnosticJob.objects.select_for_update().filter(
                job_id=job.job_id,
                node_id=node_uuid,
                upload_request_id=upload_request_id,
                status=NodeDiagnosticJob.Status.UPLOADING,
            ).first()
            if current is None:
                return False
            current.status = NodeDiagnosticJob.Status.VERIFYING
            current.error_code = ""
            current.error_message = ""
            current.save(update_fields=["status", "error_code", "error_message"])
            transaction.on_commit(
                lambda job_id=str(current.job_id), checksum=reported_checksum.lower():
                cls._enqueue_upload_verification(job_id, checksum)
            )
        return True

    @classmethod
    def verify_uploaded_artifact_worker(cls, payload: dict[str, object]) -> dict[str, object]:
        """由 Worker 校验 staging 对象并提升为不可被节点覆写的 verified 对象。"""
        if not isinstance(payload, dict) or set(payload) != {"job_id", "reported_checksum_hex"}:
            raise ValueError("诊断制品校验任务载荷无效")
        job_id = str(payload.get("job_id") or "").strip()
        reported_checksum = payload.get("reported_checksum_hex")
        try:
            uuid.UUID(job_id)
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValueError("诊断制品校验任务 job_id 非法") from exc
        if not isinstance(reported_checksum, str) or not _SHA256_HEX_RE.fullmatch(reported_checksum):
            raise ValueError("诊断制品校验任务摘要非法")
        reported_checksum = reported_checksum.lower()

        job = NodeDiagnosticJob.objects.select_related("artifact").filter(
            job_id=job_id,
            status=NodeDiagnosticJob.Status.VERIFYING,
        ).first()
        if job is None:
            return {"status": "skipped", "job_id": job_id}
        if job.execution_deadline_at is not None and job.execution_deadline_at <= timezone.now():
            cls._mark_verification_failed(job_id, "AGENT_TIMEOUT", "诊断制品校验已超过执行时限")
            return {"status": "failed", "job_id": job_id, "error": "deadline_exceeded"}

        source_key = job.artifact.object_key
        try:
            info_before = get_s3_object_info(source_key)
            if info_before is None:
                raise RuntimeError("staging object missing")
            source_size = int(info_before.size)
            if source_size < 1 or source_size > MAX_ARTIFACT_BYTES:
                raise RuntimeError("staging object size invalid")
            source_checksum = calculate_s3_object_digest(source_key, "sha256")
            if not source_checksum:
                raise RuntimeError("staging object digest unavailable")
            info_after = get_s3_object_info(source_key)
            if info_after is None or int(info_after.size) != source_size:
                raise RuntimeError("staging object changed during verification")
            before_etag = str(getattr(info_before, "etag", "") or "")
            after_etag = str(getattr(info_after, "etag", "") or "")
            if before_etag and after_etag and not hmac.compare_digest(before_etag, after_etag):
                raise RuntimeError("staging object changed during verification")
            source_checksum = source_checksum.lower()
            if not hmac.compare_digest(reported_checksum, source_checksum):
                raise RuntimeError("reported checksum mismatch")

            verified_key = cls._verified_artifact_key(job, source_checksum)
            if not copy_s3_object(source_key, verified_key):
                raise RuntimeError("verified object copy failed")
            verified_info = get_s3_object_info(verified_key)
            verified_checksum = calculate_s3_object_digest(verified_key, "sha256")
            if (
                verified_info is None
                or int(verified_info.size) != source_size
                or not verified_checksum
                or not hmac.compare_digest(source_checksum, verified_checksum.lower())
            ):
                delete_file_from_s3(verified_key)
                raise RuntimeError("verified object copy mismatch")
            staging_delete_failed = not delete_file_from_s3(source_key)
        except Exception as exc:
            from src.util.logger import Log

            Log.warning(
                "诊断制品对象独立校验失败 "
                f"job_id={job_id}: {type(exc).__name__}"
            )
            cls._mark_verification_failed(
                job_id,
                "ARTIFACT_VERIFY_FAILED",
                "诊断制品独立校验失败",
            )
            return {"status": "failed", "job_id": job_id, "error": type(exc).__name__}

        with transaction.atomic():
            current = NodeDiagnosticJob.objects.select_for_update().select_related("artifact").filter(
                job_id=job_id,
                status=NodeDiagnosticJob.Status.VERIFYING,
            ).first()
            if current is None:
                transaction.on_commit(
                    lambda object_key=verified_key: delete_file_from_s3(object_key)
                )
                return {"status": "skipped", "job_id": job_id}
            if current.execution_deadline_at is not None and current.execution_deadline_at <= timezone.now():
                cls._fail_upload_in_transaction(
                    current,
                    error_code="AGENT_TIMEOUT",
                    error_message="诊断制品校验已超过执行时限",
                )
                transaction.on_commit(
                    lambda object_key=verified_key: delete_file_from_s3(object_key)
                )
                return {"status": "failed", "job_id": job_id, "error": "deadline_exceeded"}
            current.artifact.object_key = verified_key
            current.artifact.size_bytes = source_size
            current.artifact.checksum_sha256 = source_checksum
            current.artifact.save(update_fields=["object_key", "size_bytes", "checksum_sha256"])
            current.status = NodeDiagnosticJob.Status.SUCCEEDED
            current.completed_at = timezone.now()
            if staging_delete_failed:
                current.cleanup_object_key = source_key
                current.cleanup_not_before_at = timezone.now()
            current.save(update_fields=[
                "status", "completed_at", "cleanup_object_key", "cleanup_not_before_at",
            ])
            transaction.on_commit(lambda job_id=str(current.job_id): cls._audit(job_id, "completed"))
        return {
            "status": "completed",
            "job_id": job_id,
            "size_bytes": source_size,
            "checksum_sha256": source_checksum,
        }

    @classmethod
    def expire_due(cls) -> int:
        """回收已过期制品，并恢复因节点离线或回调丢失而停滞的执行。"""
        now = timezone.now()
        stalled_ids = list(NodeDiagnosticJob.objects.filter(
            status__in=(
                NodeDiagnosticJob.Status.PENDING,
                NodeDiagnosticJob.Status.COLLECTING,
                NodeDiagnosticJob.Status.UPLOADING,
                NodeDiagnosticJob.Status.VERIFYING,
            ),
        ).filter(
            models.Q(execution_deadline_at__lte=now)
            | models.Q(execution_deadline_at__isnull=True, created_at__lte=now - DIAGNOSTIC_EXECUTION_TIMEOUT),
        ).values_list("job_id", flat=True))
        timed_out = 0
        for job_id in stalled_ids:
            candidate = NodeDiagnosticJob.objects.select_related("artifact").filter(
                job_id=job_id,
                status__in=(
                    NodeDiagnosticJob.Status.PENDING,
                    NodeDiagnosticJob.Status.COLLECTING,
                    NodeDiagnosticJob.Status.UPLOADING,
                    NodeDiagnosticJob.Status.VERIFYING,
                ),
            ).first()
            if candidate is None:
                continue
            artifact = getattr(candidate, "artifact", None)
            if artifact is not None and not delete_file_from_s3(artifact.object_key):
                NodeDiagnosticJob.objects.filter(
                    job_id=job_id,
                    status__in=(NodeDiagnosticJob.Status.PENDING, NodeDiagnosticJob.Status.COLLECTING, NodeDiagnosticJob.Status.UPLOADING),
                ).update(
                    error_code="ARTIFACT_CLEANUP_PENDING",
                    error_message="诊断制品超时回收失败，将自动重试",
                )
                continue
            with transaction.atomic():
                job = NodeDiagnosticJob.objects.select_for_update().filter(
                    job_id=job_id,
                    status__in=(
                        NodeDiagnosticJob.Status.PENDING,
                        NodeDiagnosticJob.Status.COLLECTING,
                        NodeDiagnosticJob.Status.UPLOADING,
                        NodeDiagnosticJob.Status.VERIFYING,
                    ),
                ).filter(
                    models.Q(execution_deadline_at__lte=now)
                    | models.Q(execution_deadline_at__isnull=True, created_at__lte=now - DIAGNOSTIC_EXECUTION_TIMEOUT),
                ).first()
                if job is None:
                    continue
                cleanup_not_before_at = max(
                    now + DIAGNOSTIC_UPLOAD_COMPLETION_WINDOW + DIAGNOSTIC_UPLOAD_CLEANUP_GRACE,
                    (job.upload_authorization_expires_at or now)
                    + DIAGNOSTIC_UPLOAD_COMPLETION_WINDOW
                    + DIAGNOSTIC_UPLOAD_CLEANUP_GRACE,
                )
                cleanup_object_key = ""
                current_artifact = DiagnosticArtifact.objects.filter(job=job).first()
                if current_artifact is not None:
                    cleanup_object_key = current_artifact.object_key
                    current_artifact.delete()
                job.status = NodeDiagnosticJob.Status.FAILED
                job.completed_at = now
                job.error_code = "AGENT_TIMEOUT"
                job.error_message = "节点未在诊断执行时限内返回结果"
                job.cleanup_object_key = cleanup_object_key
                job.cleanup_not_before_at = cleanup_not_before_at if cleanup_object_key else None
                job.save(update_fields=["status", "completed_at", "error_code", "error_message", "cleanup_object_key", "cleanup_not_before_at"])
                timed_out += 1
                transaction.on_commit(lambda job_id=str(job.job_id): cls._audit(job_id, "timed_out"))
        cleanup_ids = list(NodeDiagnosticJob.objects.filter(
            status__in=(NodeDiagnosticJob.Status.FAILED, NodeDiagnosticJob.Status.SUCCEEDED),
            cleanup_object_key__gt="",
            cleanup_not_before_at__lte=now,
        ).values_list("job_id", flat=True))
        cleanup_completed = 0
        for job_id in cleanup_ids:
            cleanup = NodeDiagnosticJob.objects.filter(job_id=job_id).values("cleanup_object_key").first()
            if cleanup is None or not delete_file_from_s3(str(cleanup["cleanup_object_key"])):
                continue
            with transaction.atomic():
                changed = NodeDiagnosticJob.objects.filter(
                    job_id=job_id,
                    status__in=(NodeDiagnosticJob.Status.FAILED, NodeDiagnosticJob.Status.SUCCEEDED),
                    cleanup_object_key=str(cleanup["cleanup_object_key"]),
                    cleanup_not_before_at__lte=now,
                ).update(cleanup_object_key="", cleanup_not_before_at=None)
                cleanup_completed += changed
                if changed:
                    transaction.on_commit(lambda job_id=str(job_id): cls._audit(job_id, "artifact_cleanup_completed"))
        candidates = list(NodeDiagnosticJob.objects.select_related("artifact").filter(
            status=NodeDiagnosticJob.Status.SUCCEEDED, expires_at__lte=now, deleted_at__isnull=True,
        ))
        expired = 0
        for job in candidates:
            artifact = getattr(job, "artifact", None)
            if artifact is not None and not delete_file_from_s3(artifact.object_key):
                continue
            with transaction.atomic():
                changed = NodeDiagnosticJob.objects.filter(
                    job_id=job.job_id, status=NodeDiagnosticJob.Status.SUCCEEDED, deleted_at__isnull=True,
                ).update(status=NodeDiagnosticJob.Status.EXPIRED, deleted_at=timezone.now())
                expired += changed
        return timed_out + cleanup_completed + expired
