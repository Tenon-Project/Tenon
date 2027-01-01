from __future__ import annotations

import os
import re
import subprocess
import time
import uuid
import hashlib
import secrets
from datetime import timedelta
from urllib.parse import urlparse

from django.apps import apps
from django.conf import settings
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.container_image.models import (
    ContainerImage,
    ContainerImageArtifact,
    ContainerImageBuildTask,
    ContainerImagePushSession,
)
from src.apps.container_image.event_stream import schedule_container_image_task_event
from src.apps.container_image.services import build_context_service
from src.apps.container_image.utils.registry_storage import (
    calculate_registry_image_size,
    get_registry_config,
    get_registry_push_reference,
    registry_blob_object,
    repository_manifest_revision_link,
    repository_manifest_tag_current_link,
)
from src.apps.core.persistence.transactions import run_with_lock_retry
from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.core.validation.network_rules import SSRFBlockedError, assert_outbound_url
from src.apps.group.manager.models import Node_Group
from src.apps.group.manager.services.group_resolver import GroupResolver
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.rpc import default_node_rpc
from src.util.logger import Log
from src.util.s3Utils import file_exists_in_s3, read_s3_object_text


DEFAULT_BUILD_RESULT_WAIT_SECONDS = 3600
DEFAULT_BUILD_RESULT_POLL_SECONDS = 2
DEFAULT_DOCKER_DAEMON_CHECK_SECONDS = 30
CONTAINER_IMAGE_BUILD_TASK_TYPE = "build"
_DIGEST_RE = re.compile(r'^sha256:[a-f0-9]{64}$')
_TAG_RE = re.compile(r'^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$')

# 构建任务允许的状态流转，其余转换一律拒绝
VALID_BUILD_TRANSITIONS: dict[str, set[str]] = {
    "pending": {"running", "canceled"},
    "running": {"success", "failed", "canceled"},
    "failed": {"running", "canceled"},
    "success": set(),      # 终态，不可转换
    "canceled": set(),     # 终态，不可转换
}


class ContainerImageBuildError(Exception):
    """容器镜像构建参数、状态流转或执行失败异常。"""
    pass


class ContainerImageBuildCancelled(Exception):
    """容器镜像构建任务被请求取消时抛出的内部中断异常。"""
    pass


class DockerDaemonConnectionError(ContainerImageBuildError):
    """Docker daemon 连接不可用时抛出，上层应返回 503。"""
    pass


def _numeric_setting(raw: object, name: str, default: int, minimum: int, maximum: int) -> int:
    """读取整型配置项并限制在指定闭区间内。

    Args:
        raw: settings 中读取的原始配置值。
        name: 回退环境变量名称。
        default: 解析失败时使用的默认值。
        minimum: 允许的最小值。
        maximum: 允许的最大值。

    Returns:
        钳制后的整数值。
    """
    if raw in (None, ""):
        raw = os.getenv(name, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(value, maximum))


def _build_result_wait_seconds() -> int:
    """返回等待远程构建结果的最大秒数。

    Returns:
        钳制后的等待秒数。
    """
    return _numeric_setting(
        settings.CONTAINER_IMAGE_BUILD_RESULT_WAIT_SECONDS,
        "CONTAINER_IMAGE_BUILD_RESULT_WAIT_SECONDS",
        DEFAULT_BUILD_RESULT_WAIT_SECONDS,
        60,
        24 * 3600,
    )


def _build_result_poll_seconds() -> int:
    """返回构建结果轮询间隔秒数。

    Returns:
        钳制后的轮询秒数。
    """
    return _numeric_setting(
        settings.CONTAINER_IMAGE_BUILD_RESULT_POLL_SECONDS,
        "CONTAINER_IMAGE_BUILD_RESULT_POLL_SECONDS",
        DEFAULT_BUILD_RESULT_POLL_SECONDS,
        1,
        60,
    )


def _docker_daemon_check_seconds() -> int:
    """返回检测 Docker daemon 连通性的超时秒数。

    Returns:
        钳制后的超时秒数。
    """
    return _numeric_setting(
        settings.CONTAINER_IMAGE_DOCKER_DAEMON_CHECK_SECONDS,
        "CONTAINER_IMAGE_DOCKER_DAEMON_CHECK_SECONDS",
        DEFAULT_DOCKER_DAEMON_CHECK_SECONDS,
        1,
        300,
    )


def _allow_plaintext_node_registry_password() -> bool:
    """远程构建是否允许明文传仓库密码（默认关闭）。

    优先 settings，其次环境变量。settings 缺失时退回环境变量而不是抛
    AttributeError——这个开关是安全默认关闭项，读不到即按关闭处理即可，
    不该让构建功能整体崩掉。

    Returns:
        是否允许明文传输仓库密码。
    """
    raw = getattr(settings, "CONTAINER_IMAGE_ALLOW_PLAINTEXT_NODE_REGISTRY_PASSWORD", None)
    if raw is None:
        raw = os.getenv("CONTAINER_IMAGE_ALLOW_PLAINTEXT_NODE_REGISTRY_PASSWORD", "")
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def _validate_status_transition(current: str, target: str) -> None:
    """校验状态转换合法性，非法转换抛出 ContainerImageBuildError。

    Args:
        current: 当前任务状态。
        target: 目标任务状态。

    Raises:
        ContainerImageBuildError: 目标状态不在允许流转集合中。
    """
    allowed = VALID_BUILD_TRANSITIONS.get(current, set())
    if target not in allowed:
        raise ContainerImageBuildError(
            f"非法状态转换: {current} \u2192 {target}"
        )


def verify_image_digest(digest: str) -> str:
    """校验镜像 digest 格式合法性。

    合法格式: sha256:<64位十六进制>
    如果 digest 不包含 sha256: 前缀，会自动补全。
    校验失败抛出 ContainerImageBuildError。

    Args:
        digest: 待校验的镜像摘要字符串。

    Returns:
        标准化后的 digest 字符串。

    Raises:
        ContainerImageBuildError: 摘要为空或格式不合法。
    """
    digest = (digest or "").strip().lower()
    if not digest:
        raise ContainerImageBuildError("镜像 digest 不能为空")
    if not digest.startswith("sha256:"):
        digest = f"sha256:{digest}"
    if not _DIGEST_RE.match(digest):
        raise ContainerImageBuildError(f"镜像 digest 格式无效: {digest[:80]}")
    return digest


def validate_image_tag(tag: str) -> str:
    """校验镜像 tag 格式合法性。

    Docker tag 规范:
    - 长度 1~128 字符
    - 首字符为字母或数字或下划线
    - 后续字符为字母、数字、点、连字符或下划线
    - 拒绝空字符串、纯空格或包含非法字符的 tag

    Args:
        tag: 待校验的镜像标签。

    Returns:
        标准化后的 tag 字符串。

    Raises:
        ContainerImageBuildError: 标签为空、超长或包含非法字符。
    """
    value = (tag or "").strip()
    if not value:
        raise ContainerImageBuildError("镜像 tag 不能为空")
    if len(value) > 128:
        raise ContainerImageBuildError("镜像 tag 长度不能超过 128 字符")
    if not _TAG_RE.match(value):
        raise ContainerImageBuildError(
            f"镜像 tag 格式无效: {value[:80]}（须以字母/数字/下划线开头，仅含字母数字._-）"
        )
    return value


def validate_context_url(context_url: str) -> str:
    """校验 Docker Build context URL 的合法性与安全性（SSRF 防护）。

    Args:
        context_url: 待校验的构建上下文 URL。

    Returns:
        通过校验的 URL。

    Raises:
        ContainerImageBuildError: URL 格式不合法或目标地址不安全时抛出。
    """
    value = str(context_url or "").strip()
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ContainerImageBuildError("Build context 只支持 http(s) URL")
    try:
        assert_outbound_url(value)
    except SSRFBlockedError as exc:
        raise ContainerImageBuildError(str(exc)) from exc
    return value


def validate_dockerfile_path(dockerfile: str | None) -> str:
    """规范化并校验 Dockerfile 相对路径。

    Args:
        dockerfile: 原始 Dockerfile 路径。

    Returns:
        使用 ``/`` 分隔的安全相对路径。

    Raises:
        ContainerImageBuildError: 路径为绝对路径或包含非法段。
    """
    value = str(dockerfile or "Dockerfile").strip() or "Dockerfile"
    normalized = value.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    if normalized.startswith("/") or "\x00" in normalized or not parts:
        raise ContainerImageBuildError("Dockerfile 必须是相对路径")
    if any(part in {".", ".."} for part in parts):
        raise ContainerImageBuildError("Dockerfile 路径不能包含 . 或 ..")
    return "/".join(parts)


def sync_built_image_metadata(
    *,
    repository: str,
    tag: str,
    architecture: str,
    digest: str = "",
    media_type: str = "application/vnd.docker.distribution.manifest.v2+json",
    source_reference: str = "",
    source_type: str = "docker_build",
    description: str = "",
    creator=None,
) -> ContainerImage:
    """将构建完成的镜像元数据同步到数据库并在提交后触发扫描。

    Args:
        repository: 目标仓库名。
        tag: 镜像标签。
        architecture: 镜像架构。
        digest: 构建产出的镜像摘要。
        media_type: Manifest 媒体类型。
        source_reference: 来源引用描述。
        source_type: 镜像来源类型。
        description: 镜像描述文本。
        creator: 创建者用户实例。

    Returns:
        新建或更新后的 ``ContainerImage`` 实例。

    Raises:
        ContainerImageBuildError: 标签非法或目标镜像已设为不可变。
    """
    digest = (digest or "").strip().lower()
    if digest and not digest.startswith("sha256:"):
        digest = f"sha256:{digest}"

    tag = validate_image_tag(tag)

    registry_config = get_registry_config()
    manifest_object = ""
    if digest:
        manifest_object = repository_manifest_revision_link(repository, digest)
        if not file_exists_in_s3(manifest_object):
            blob_object = registry_blob_object(digest)
            manifest_object = blob_object if file_exists_in_s3(blob_object) else ""
    else:
        manifest_object = repository_manifest_tag_current_link(repository, tag)
        if file_exists_in_s3(manifest_object):
            digest = read_s3_object_text(manifest_object) or ""
        else:
            manifest_object = ""

    total_size = calculate_registry_image_size(digest, fallback_object=manifest_object)

    base_prefix = f"{registry_config['storage_prefix']}/" if registry_config["storage_prefix"] else ""
    with transaction.atomic():
        image = ContainerImage.objects.filter(repository=repository, tag=tag, architecture=architecture).first()
        if image and image.immutable:
            raise ContainerImageBuildError(
                f"镜像 {repository}:{tag} ({architecture}) 已设为不可变标签，禁止覆盖"
            )
        if not image:
            image_id = uuid.uuid4()
            image = ContainerImage.objects.create(
                id=image_id,
                name=repository.split("/")[-1],
                repository=repository,
                tag=tag,
                architecture=architecture,
                object_prefix=f"container-images/{image_id}/",
                creator=creator,
            )
        elif not image.object_prefix:
            image.object_prefix = f"container-images/{image.id}/"
        image.name = repository.split("/")[-1]
        image.digest = digest
        image.media_type = media_type
        image.source_type = source_type
        image.source_reference = source_reference
        image.registry_path = f"{base_prefix}docker/registry/v2/repositories/{repository}"
        image.description = description
        image.status = "ready"
        image.total_size = total_size
        image.manifest_object = manifest_object
        image.save()

        if digest:
            ContainerImageArtifact.objects.update_or_create(
                image=image,
                file_name=digest.replace(":", "_"),
                defaults={
                    "artifact_type": "manifest",
                    "object_name": registry_blob_object(digest),
                    "digest": digest,
                    "media_type": media_type,
                    "size": total_size,
                    "uploaded": file_exists_in_s3(registry_blob_object(digest)),
                },
            )

    # 镜像变为 ready 后异步触发漏洞扫描
    from src.apps.container_image.tasks import schedule_image_scan_after_commit
    schedule_image_scan_after_commit(str(image.id))

    return image


def _set_task_progress(task: ContainerImageBuildTask, **kwargs) -> None:
    """更新构建任务进度并调度任务事件推送。

    Args:
        task: 目标构建任务实例。
        **kwargs: 要合并进 ``progress`` JSON 的字段。
    """
    progress = task.progress or {}
    progress.update(kwargs)
    task.progress = progress
    task.save(update_fields=["progress"])
    schedule_container_image_task_event(
        CONTAINER_IMAGE_BUILD_TASK_TYPE,
        str(task.id),
        status=task.status,
        progress=dict(progress),
        image_id=str(task.image_id) if task.image_id else "",
        error_message=task.error_message or "",
    )


def _refresh_task(task: ContainerImageBuildTask) -> ContainerImageBuildTask:
    """重新从数据库加载构建任务及其创建者关联。

    Args:
        task: 原构建任务实例。

    Returns:
        最新状态的 ``ContainerImageBuildTask`` 实例。
    """
    return ContainerImageBuildTask.objects.select_related("creator").get(id=task.id)


def _raise_if_cancelled(task: ContainerImageBuildTask) -> None:
    """检查任务是否已被取消，若是则抛出中断异常。

    Args:
        task: 目标构建任务实例。

    Raises:
        ContainerImageBuildCancelled: 任务已取消或已收到取消请求。
    """
    task.refresh_from_db(fields=["status", "cancel_requested"])
    if task.status == "canceled" or task.cancel_requested:
        raise ContainerImageBuildCancelled("Docker Build任务已取消")


def _fail_task(task: ContainerImageBuildTask, message: str, *, error_key: str = "api.containerImage.buildFailed") -> dict:
    """将运行中的构建任务标记为失败并推送状态事件。

    Args:
        task: 目标构建任务实例。
        message: 错误详情信息。
        error_key: 国际化错误键。

    Returns:
        失败结果字典。
    """
    # 按 VALID_BUILD_TRANSITIONS 校验：只有 running 能转入 failed，终态任务不再改写
    try:
        _validate_status_transition(task.status, "failed")
    except ContainerImageBuildError:
        Log.warning(f"Build 任务 {task.id} 无法标记失败: 当前状态 {task.status}")
        return {"success": False, "task_id": str(task.id), "status": task.status}
    task.status = "failed"
    task.error_message = str(message)[:4000]
    task.finished_at = timezone.now()
    task.progress = {
        **(task.progress or {}),
        "stage": "failed",
        "stageKey": "containerImages.buildStage.failed",
        "errorKey": error_key,
        "errorParams": {"detail": str(message)[:500]},
    }
    task.save(update_fields=["status", "error_message", "finished_at", "progress"])
    schedule_container_image_task_event(
        CONTAINER_IMAGE_BUILD_TASK_TYPE,
        str(task.id),
        status=task.status,
        progress=dict(task.progress or {}),
        image_id=str(task.image_id) if task.image_id else "",
        error_message=task.error_message or "",
    )
    return {"success": False, "task_id": str(task.id), "error": str(message)}


def _cancel_task(task: ContainerImageBuildTask, message: str = "Docker Build任务已取消") -> dict:
    """将可取消的构建任务标记为已取消并推送状态事件。

    Args:
        task: 目标构建任务实例。
        message: 取消说明信息。

    Returns:
        取消结果字典。
    """
    task.refresh_from_db()
    # 按 VALID_BUILD_TRANSITIONS 校验：pending/running/failed 都可取消，终态任务不再改写
    try:
        _validate_status_transition(task.status, "canceled")
    except ContainerImageBuildError:
        Log.warning(f"Build 任务 {task.id} 无法取消: 当前状态 {task.status}")
        return {"success": False, "task_id": str(task.id), "status": task.status}
    task.status = "canceled"
    task.cancel_requested = True
    task.error_message = str(message)[:4000]
    task.finished_at = timezone.now()
    task.progress = {
        **(task.progress or {}),
        "stage": "canceled",
        "stageKey": "containerImages.buildStage.canceled",
        "current": task.progress.get("current", 0) if isinstance(task.progress, dict) else 0,
    }
    task.save(update_fields=["status", "cancel_requested", "error_message", "finished_at", "progress"])
    schedule_container_image_task_event(
        CONTAINER_IMAGE_BUILD_TASK_TYPE,
        str(task.id),
        status=task.status,
        progress=dict(task.progress or {}),
        image_id=str(task.image_id) if task.image_id else "",
        error_message=task.error_message or "",
    )
    return {"success": False, "task_id": str(task.id), "status": "canceled"}


def _run_command(
    command: list[str],
    *,
    timeout_seconds: int,
    input_text: str | None = None,
    task: ContainerImageBuildTask | None = None,
) -> subprocess.CompletedProcess:
    """执行外部命令并支持按构建任务取消信号中断子进程。

    Args:
        command: 命令参数列表。
        timeout_seconds: 命令超时秒数。
        input_text: 可选标准输入文本。
        task: 可选关联构建任务，提供时定期检测取消标记。

    Returns:
        ``subprocess.CompletedProcess`` 执行结果。

    Raises:
        subprocess.TimeoutExpired: 命令执行超时。
        ContainerImageBuildCancelled: 关联任务被取消。
    """
    if task is None:
        return subprocess.run(
            command,
            input=input_text,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )

    _raise_if_cancelled(task)
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE if input_text is not None else None,
        text=True,
    )
    try:
        deadline = time.monotonic() + timeout_seconds
        while True:
            try:
                wait_for = max(0.1, min(1.0, deadline - time.monotonic()))
                stdout, stderr = process.communicate(input=input_text, timeout=wait_for)
                return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                input_text = None
                if time.monotonic() >= deadline:
                    process.kill()
                    stdout, stderr = process.communicate()
                    raise subprocess.TimeoutExpired(command, timeout_seconds, output=stdout, stderr=stderr)
                _raise_if_cancelled(task)
    except ContainerImageBuildCancelled:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        raise


def _hash_push_password(password: str, salt: str) -> str:
    """使用 HMAC-SHA512 计算临时 Push 会话密码哈希。

    Args:
        password: 明文密码。
        salt: 随机盐字符串。

    Returns:
        十六进制哈希摘要。
    """
    import hmac

    return hmac.new(salt.encode('utf-8'), password.encode('utf-8'), hashlib.sha512).hexdigest()


def _issue_build_push_session(task: ContainerImageBuildTask, timeout_seconds: int) -> tuple[ContainerImagePushSession, str]:
    """为构建任务签发临时 Push 认证会话。

    Args:
        task: 目标构建任务实例。
        timeout_seconds: 构建超时秒数，用于计算会话有效期。

    Returns:
        ``(session, plaintext_password)`` 二元组。
    """
    expires = max(600, min(timeout_seconds + 900, 6 * 60 * 60))
    username = f"build_{secrets.token_urlsafe(18).replace('-', '').replace('_', '')[:24]}"
    password = secrets.token_urlsafe(36)
    salt = secrets.token_hex(16)
    session = ContainerImagePushSession.objects.create(
        repository=task.target_repository,
        tag=task.target_tag,
        architecture=task.architecture,
        purpose="push",
        username=username,
        password_hash=_hash_push_password(password, salt),
        password_salt=salt,
        expires_at=timezone.now() + timedelta(seconds=expires),
        creator=task.creator,
    )
    return session, password


def _revoke_push_session(session: ContainerImagePushSession | None) -> None:
    """撤销构建完成后不再需要的临时 Push 会话。

    Args:
        session: 目标会话实例，为空时直接跳过。
    """
    if not session:
        return
    try:
        session.status = "revoked"
        session.save(update_fields=["status"])
    except Exception as exc:
        Log.warning(f"撤销 Docker Build 临时 Push 会话失败: {exc}")


def _check_docker_daemon(timeout_seconds: int | None = None) -> None:
    """检测 Docker daemon 是否可达，不可达时抛出 DockerDaemonConnectionError。

    Args:
        timeout_seconds: 可选检测超时秒数。

    Raises:
        DockerDaemonConnectionError: Docker 未安装、超时或不可连接。
    """
    timeout = min(timeout_seconds or _docker_daemon_check_seconds(), _docker_daemon_check_seconds())
    try:
        result = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        if result.returncode != 0:
            raise DockerDaemonConnectionError(
                f"Docker daemon 不可用: {(result.stderr or result.stdout or '未知错误')[:200]}"
            )
    except FileNotFoundError:
        raise DockerDaemonConnectionError("Docker 未安装或不在 PATH 中")
    except subprocess.TimeoutExpired:
        raise DockerDaemonConnectionError("Docker daemon 响应超时")
    except OSError as exc:
        raise DockerDaemonConnectionError(f"无法连接 Docker daemon: {exc}")


def _docker_login(username: str, password: str, timeout_seconds: int) -> None:
    """通过标准输入向本地目标 Registry 执行 ``docker login``。

    Args:
        username: 临时会话用户名。
        password: 临时会话明文密码。
        timeout_seconds: 登录命令超时上限秒数。

    Raises:
        ContainerImageBuildError: 登录命令返回非零退出码。
    """
    config = get_registry_config()
    result = _run_command(
        ["docker", "login", config["host"], "-u", username, "--password-stdin"],
        timeout_seconds=min(timeout_seconds, 120),
        input_text=password,
    )
    if result.returncode != 0:
        raise ContainerImageBuildError(result.stderr or result.stdout or "Docker registry 登录失败")


def _parse_repo_digest(output: str) -> str:
    """从 Docker 命令输出中提取 ``sha256:`` 摘要。

    Args:
        output: Docker 输出文本。

    Returns:
        解析到的摘要字符串，未找到时返回空字符串。
    """
    for item in str(output or "").splitlines():
        if "@sha256:" in item:
            return item.rsplit("@", 1)[-1].strip()
    return ""


def _cleanup_docker_resources(push_reference: str) -> None:
    """构建超时或失败后清理 Docker 容器与临时镜像。

    Args:
        push_reference: 临时构建目标镜像引用。
    """
    try:
        subprocess.run(
            ["docker", "container", "prune", "-f", "--filter", f"label=build_ref={push_reference}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30, check=False,
        )
    except Exception as exc:
        Log.warning(f"Docker 容器清理失败: {exc}")
    try:
        subprocess.run(
            ["docker", "image", "rm", "-f", push_reference],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30, check=False,
        )
    except Exception as exc:
        Log.warning(f"Docker 镜像清理失败: {exc}")


def _persist_build_phase_logs(task: ContainerImageBuildTask, phase: str, stdout: str, stderr: str) -> None:
    """将构建或推送阶段的完整双流输出写入统一业务日志后端（不做 4000/8000 截断）。"""
    import uuid as _uuid
    from datetime import datetime, timezone as _tz
    from src.apps.core.business_logs.contracts import LogEventV1, LogScope
    from src.apps.core.business_logs.service import BusinessLogService

    try:
        now = datetime.now(_tz.utc)
        task_id = str(task.id)
        attempt = str(getattr(task, "attempt", 1) or 1)
        exec_id = f"{task_id}:{attempt}:{phase}"
        events: list[LogEventV1] = []
        seq = 0
        for stream, content in (("stdout", stdout or ""), ("stderr", stderr or "")):
            if not content:
                continue
            raw = content.encode("utf-8", errors="replace")
            chunk_size = 64 * 1024
            offset = 0
            for start in range(0, len(raw), chunk_size):
                chunk = raw[start : start + chunk_size]
                eid = str(_uuid.uuid5(_uuid.NAMESPACE_URL, f"tenon:build:{exec_id}:{stream}:{seq}"))
                events.append(
                    LogEventV1(
                        event_id=eid,
                        owner="container_image",
                        scope_id=task_id,
                        kind="build_output",
                        occurred_at=now,
                        accepted_at=now,
                        resource_type="build_task",
                        resource_id=task_id,
                        execution_id=exec_id,
                        stream=stream,
                        seq=seq,
                        source_offset=offset,
                        stored_offset=offset,
                        record_type="fragment",
                        body=chunk,
                        attrs={"phase": phase},
                    )
                )
                offset += len(chunk)
                seq += 1
        if events:
            BusinessLogService().append_batch(
                LogScope(owner="container_image", scope_id=task_id, is_system=True),
                events,
                prefer_queue=False,
                fallback_to_staging=True,
            )
    except Exception as exc:
        Log.warning(f"持久化构建输出日志失败 task={getattr(task, 'id', '')}: {type(exc).__name__}")


def _panel_build(task: ContainerImageBuildTask, timeout_seconds: int) -> dict:
    """在面板本机通过 Docker CLI 执行镜像构建与推送。

    Args:
        task: 目标构建任务实例。
        timeout_seconds: 构建与推送超时秒数。

    Returns:
        包含产出 ``digest`` 和截断日志的字典。

    Raises:
        DockerDaemonConnectionError: Docker daemon 不可用。
        ContainerImageBuildError: 构建或推送失败/超时。
    """
    push_reference = get_registry_push_reference(task.target_repository, task.target_tag)
    session = None
    # 构建前先确认 Docker daemon 可连，避免把连接失败当成构建失败记进任务
    _check_docker_daemon()
    _set_task_progress(task, stage="build", stageKey="containerImages.buildStage.build", current=0, total=3)
    try:
        try:
            build = _run_command(
                ["docker", "build", "-f", task.dockerfile, "-t", push_reference, task.context_url],
                timeout_seconds=timeout_seconds,
                task=task,
            )
        except subprocess.TimeoutExpired:
            # 超时后必须清掉 Docker 容器与临时资源，否则会残留占着磁盘和标签
            _cleanup_docker_resources(push_reference)
            raise ContainerImageBuildError(f"Docker 构建超时（{timeout_seconds}秒），已清理残留资源")
        except (ConnectionRefusedError, OSError) as exc:
            raise DockerDaemonConnectionError(f"Docker daemon 连接失败: {exc}")
        _persist_build_phase_logs(task, "build", build.stdout, build.stderr)
        if build.returncode != 0:
            raise ContainerImageBuildError((build.stderr or build.stdout or "docker build failed")[-4000:])

        _raise_if_cancelled(task)
        _set_task_progress(task, stage="push", stageKey="containerImages.buildStage.push", current=1, total=3)
        session, password = _issue_build_push_session(task, timeout_seconds)
        _raise_if_cancelled(task)
        _docker_login(session.username, password, timeout_seconds)
        try:
            push = _run_command(["docker", "push", push_reference], timeout_seconds=timeout_seconds, task=task)
        except subprocess.TimeoutExpired:
            _cleanup_docker_resources(push_reference)
            raise ContainerImageBuildError(f"Docker 推送超时（{timeout_seconds}秒），已清理残留资源")
        except (ConnectionRefusedError, OSError) as exc:
            raise DockerDaemonConnectionError(f"Docker daemon 连接失败: {exc}")
        _persist_build_phase_logs(task, "push", push.stdout, push.stderr)
        if push.returncode != 0:
            raise ContainerImageBuildError((push.stderr or push.stdout or "docker push failed")[-4000:])

        _raise_if_cancelled(task)
        _set_task_progress(task, stage="sync", stageKey="containerImages.buildStage.sync", current=2, total=3)
        digest = _parse_repo_digest(push.stdout) or _parse_repo_digest(push.stderr)
        if not digest:
            inspect = _run_command(
                ["docker", "image", "inspect", push_reference, "--format", "{{json .RepoDigests}}"],
                timeout_seconds=60,
                task=task,
            )
            digest = _parse_repo_digest(inspect.stdout)
        return {"digest": digest, "logs": (build.stdout + "\n" + push.stdout)[-8000:]}
    finally:
        _revoke_push_session(session)


def _node_is_online(node: Node) -> bool:
    """检查指定节点当前是否在线。

    Args:
        node: 目标节点实例。

    Returns:
        节点在线返回 ``True``，否则返回 ``False``。
    """
    return Node_BaseInfo.objects.filter(node=node, online=True).exists()


def _resolve_node_for_task(task: ContainerImageBuildTask) -> Node:
    """解析构建任务的目标节点。

    当 ``task.runner == "node"`` 时，除校验节点存在与在线外，还需校验任务
    创建者对该节点的 Docker 写权限（与节点控制 WebSocket 路径一致），
    防止 runner=node 绕过节点 Docker 权限校验。

    Args:
        task: 容器镜像构建任务实例。

    Returns:
        解析得到的在线 ``Node`` 实例。

    Raises:
        ContainerImageBuildError: 节点不存在、未在线，或创建者无 Docker 权限。
    """
    if task.runner == "node":
        node = Node.objects.filter(uuid=task.node_uuid).first()
        if not node:
            raise ContainerImageBuildError("指定节点不存在")
        if not _node_is_online(node):
            raise ContainerImageBuildError("指定节点未在线")
        # 校验构建任务创建者对该节点的 Docker 写权限
        from src.apps.node_manager.api.docker_manager import user_has_docker_permission

        creator = task.creator
        if creator is None and task.creator_id:
            from src.apps.user_manager.models import User

            creator = User.objects.filter(id=task.creator_id).first()
        if creator is not None and not user_has_docker_permission(creator, "build"):
            raise ContainerImageBuildError("当前用户无权在指定节点执行 Docker 操作")
        return node

    if task.runner == "cluster":
        if not task.group_id:
            raise ContainerImageBuildError("未配置构建集群")
        group = Node_Group.objects.filter(id=task.group_id).first()
        if not group:
            raise ContainerImageBuildError("指定集群不存在")
        selection = GroupResolver.resolve(group, user=task.creator)
        for node in selection.nodes:
            if _node_is_online(node):
                return node
        raise ContainerImageBuildError("指定集群没有在线节点")

    raise ContainerImageBuildError("不支持的构建运行位置")


def _node_build(task: ContainerImageBuildTask, timeout_seconds: int) -> dict:
    """通过节点 RPC 在远程节点或集群上执行镜像构建与推送。

    Args:
        task: 目标构建任务实例。
        timeout_seconds: 构建超时秒数。

    Returns:
        包含摘要、日志、节点 UUID 与请求 ID 的字典。

    Raises:
        ContainerImageBuildError: 凭据策略禁止、节点不可用或 RPC 构建失败。
    """
    _raise_if_cancelled(task)
    if not _allow_plaintext_node_registry_password():
        raise ContainerImageBuildError("远程 Docker Build 暂不支持安全 registry 凭据传输，请使用 panel runner 或升级节点协议")
    node = _resolve_node_for_task(task)
    session, password = _issue_build_push_session(task, timeout_seconds)
    request_id = str(uuid.uuid4())
    response_cache_key = f"{CACHE_PREFIX_DOCKER_RESPONSE}:{node.uuid}:{request_id}"
    push_reference = get_registry_push_reference(task.target_repository, task.target_tag)
    registry_config = get_registry_config()
    payload = {
        "request_id": request_id,
        "resource": "image",
        "operation": "build",
        "context_url": task.context_url,
        "dockerfile": task.dockerfile,
        "repository": push_reference.rsplit(":", 1)[0],
        "tag": task.target_tag,
        "image": push_reference,
        "push": True,
        "timeout": timeout_seconds,
        "registry_login": {
            "server": registry_config["host"],
            "username": session.username,
            "password": password,
        },
    }
    try:
        _set_task_progress(
            task,
            stage="dispatch",
            stageKey="containerImages.buildStage.dispatch",
            current=0,
            total=3,
            request_id=request_id,
            node_uuid=str(node.uuid),
        )
        _raise_if_cancelled(task)
        rpc_timeout_ms = max(1000, min(timeout_seconds + 60, _build_result_wait_seconds()) * 1000)
        try:
            result = default_node_rpc.docker.image_build(
                str(node.uuid),
                payload,
                actor_user_id=task.creator_id,
                timeout_ms=rpc_timeout_ms,
            )
        except GatewayRpcError as exc:
            raise ContainerImageBuildError(f"节点 Docker Build RPC 失败: {exc.message}") from exc

        if not result.get("ok"):
            raise ContainerImageBuildError(result.get("error") or result.get("message") or "节点 Docker Build 失败")
        data = result.get("data") or {}
        return {
            "digest": data.get("digest") or data.get("repo_digest", ""),
            "logs": data.get("logs", ""),
            "node_uuid": str(node.uuid),
            "request_id": request_id,
        }
    finally:
        _revoke_push_session(session)


def _build_timeout_seconds() -> int:
    """从系统设置读取 Docker Build 超时秒数。

    Returns:
        限定范围内的超时秒数，异常时回退 3600 秒。
    """
    try:
        from src.apps.setting.models import Settings
        minutes_row = Settings.objects.filter(key="container_image.build_timeout_minutes").first()
        if minutes_row is not None:
            return max(1, min(int(minutes_row.value), 24 * 60)) * 60
        seconds_row = Settings.objects.filter(key="container_image.build_timeout_seconds").first()
        if seconds_row is not None:
            return max(60, min(int(seconds_row.value), 24 * 3600))
        return 3600
    except Exception:
        return 3600


def _claim_build_task(task_id: str) -> dict:
    """在单个事务里尝试把任务从 pending/failed 抢占为 running。

    返回 ``{"claimed": True, ...}`` 表示抢占成功并已发出状态事件；
    返回其它结果表示无需/无法抢占（不存在、已取消、已是其它状态、抢输）。

    Args:
        task_id: 目标构建任务 ID。

    Returns:
        抢占结果字典。
    """
    with transaction.atomic():
        task = ContainerImageBuildTask.objects.select_for_update().select_related(
            "creator",
            "build_context_version",
            "build_context_version__context",
        ).filter(id=task_id).first()
        if not task:
            return {"success": False, "task_id": str(task_id), "error": "task not found"}
        if task.status == "canceled" or task.cancel_requested:
            return _cancel_task(task)
        if task.status not in {"pending", "failed"}:
            return {"success": False, "task_id": str(task.id), "status": task.status}
        _validate_status_transition(task.status, "running")

        queued_progress = {"stage": "queued", "stageKey": "containerImages.buildStage.queued", "current": 0, "total": 3}
        claimed = ContainerImageBuildTask.objects.filter(
            id=task.id,
            status__in={"pending", "failed"},
            cancel_requested=False,
        ).update(
            status="running",
            cancel_requested=False,
            started_at=timezone.now(),
            finished_at=None,
            error_message="",
            progress=queued_progress,
        )
        if not claimed:
            task.refresh_from_db(fields=["status", "cancel_requested"])
            if task.status == "canceled" or task.cancel_requested:
                return _cancel_task(task)
            return {"success": False, "task_id": str(task.id), "status": task.status}

        task.refresh_from_db(fields=["status", "cancel_requested", "started_at", "finished_at", "error_message", "progress"])
        schedule_container_image_task_event(
            CONTAINER_IMAGE_BUILD_TASK_TYPE,
            str(task.id),
            status=task.status,
            progress=dict(task.progress or {}),
            image_id=str(task.image_id) if task.image_id else "",
            error_message=task.error_message or "",
        )
        return {"claimed": True, "task": task}


def run_build_task(task_id: str) -> dict:
    """抢占并执行指定容器镜像构建任务，同步产出的镜像元数据。

    Args:
        task_id: 目标构建任务 ID。

    Returns:
        执行结果字典，包含 ``success``、``task_id`` 及镜像或状态信息。
    """
    timeout_seconds = _build_timeout_seconds()
    # SQLite 在 transaction_mode=IMMEDIATE 下，并发 BEGIN IMMEDIATE 会直接抛
    # ``database table is locked``（错误发生在 transaction.atomic().__enter__，
    # busy_timeout 对它无效）。抢占只是短事务且天然幂等（条件 UPDATE 本身
    # 做 compare-and-set），瞬时锁冲突重试即可——否则开发环境（SQLite 是默认
    # DEBUG 后端）并发提交构建任务会直接失败而不是「抢输的一方拿到 status」。
    claim = run_with_lock_retry(lambda: _claim_build_task(task_id))
    if not claim.get("claimed"):
        return claim
    task = claim["task"]

    try:
        _raise_if_cancelled(task)
        # 目标 tag 与 digest 走同一套校验，避免两条路径的合法值不一致
        if task.target_tag is not None:
            task.target_tag = validate_image_tag(task.target_tag)
            task.save(update_fields=["target_tag"])
        source_reference = task.context_url
        source_description = f"Docker Build: {task.context_url}"
        if task.build_context_version_id:
            task.refresh_from_db(fields=["build_context_version", "context_url", "dockerfile"])
            version = task.build_context_version
            if not version:
                raise ContainerImageBuildError("Build Context版本不存在")
            task.context_url = build_context_service.get_build_context_url(version)
            task.dockerfile = validate_dockerfile_path(version.dockerfile or task.dockerfile)
            task.save(update_fields=["context_url", "dockerfile"])
            source_reference = f"build-context:{version.context_id}:{version.commit_sha or version.version}"
            commit_label = version.commit_sha[:12] if version.commit_sha else version.version
            source_description = f"Docker Build: {version.context.name} {version.version} ({commit_label})"
        task.context_url = validate_context_url(task.context_url)
        task.dockerfile = validate_dockerfile_path(task.dockerfile)
        task.save(update_fields=["context_url", "dockerfile"])
        if task.runner == "panel":
            result = _panel_build(task, timeout_seconds)
        elif task.runner in {"node", "cluster"}:
            result = _node_build(task, timeout_seconds)
        else:
            raise ContainerImageBuildError("不支持的构建运行位置")

        _raise_if_cancelled(task)
        built_digest = result.get("digest") or ""
        if built_digest:
            verify_image_digest(built_digest)
        
        image = sync_built_image_metadata(
            repository=task.target_repository,
            tag=task.target_tag,
            architecture=task.architecture,
            digest=built_digest,
            source_reference=source_reference,
            description=source_description,
            creator=task.creator,
        )
        task.status = "success"
        task.image = image
        task.finished_at = timezone.now()
        task.progress = {
            **(task.progress or {}),
            "stage": "completed",
            "stageKey": "containerImages.buildStage.completed",
            "current": 3,
            "total": 3,
            "digest": image.digest,
            "logs": str(result.get("logs") or "")[-8000:],
        }
        if result.get("node_uuid"):
            task.progress["node_uuid"] = result.get("node_uuid")
        if result.get("request_id"):
            task.progress["request_id"] = result.get("request_id")
        task.save(update_fields=["status", "image", "finished_at", "progress"])
        schedule_container_image_task_event(
            CONTAINER_IMAGE_BUILD_TASK_TYPE,
            str(task.id),
            status=task.status,
            progress=dict(task.progress or {}),
            image_id=str(task.image_id) if task.image_id else "",
            error_message=task.error_message or "",
        )
        return {"success": True, "task_id": str(task.id), "image_id": str(image.id)}
    except ContainerImageBuildCancelled:
        return _cancel_task(task)
    except (ContainerImageBuildError, IntegrityError, Exception) as exc:
        try:
            _raise_if_cancelled(task)
        except ContainerImageBuildCancelled:
            return _cancel_task(task)
        Log.error(f"Docker Build 任务失败: {task.id}: {exc}")
        return _fail_task(task, str(exc))
