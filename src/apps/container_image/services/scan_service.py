"""容器镜像漏洞扫描服务（基于 Trivy）。

通过子进程调用 Trivy 二进制扫描镜像，解析 JSON 输出并将漏洞汇总写回
``ContainerImage``。当 Trivy 缺失时降级为 ``scan_status='skipped'``，
绝不向调用方抛出异常或导致 5xx。
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from typing import Any

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from src.apps.container_image.models import ContainerImage
from src.util.logger import Log


DEFAULT_TRIVY_TIMEOUT = 300  # 5 分钟
TRIVY_BINARY_NAME = "trivy"

# Trivy 标准严重等级（参考 https://aquasecurity.github.io/trivy）
SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_LOW = "LOW"

# 镜像引用合法字符（仓库 + 标签/摘要），不允许 shell 元字符。
_IMAGE_REF_SAFE_RE = re.compile(r"^[a-zA-Z0-9._:/@\-]+$")


def _scan_timeout() -> int:
    """获取并限制 Trivy 扫描超时时间（秒）。

    Returns:
        介于 30 秒到 24 小时之间的超时秒数。
    """
    configured = settings.TRIVY_SCAN_TIMEOUT
    try:
        value = int(configured)
    except (TypeError, ValueError):
        return DEFAULT_TRIVY_TIMEOUT
    return max(30, min(value, 24 * 3600))


def _trivy_binary() -> str | None:
    """返回 trivy 二进制绝对路径；不存在时返回 None。

    Returns:
        可执行文件绝对路径，未安装时返回 ``None``。
    """
    binary = settings.TRIVY_BINARY
    return shutil.which(binary)


def _build_image_ref(image: ContainerImage) -> str:
    """构造扫描使用的镜像引用，避免 shell 元字符注入。

    Args:
        image: 容器镜像模型实例。

    Returns:
        校验通过的 ``repository:tag`` 镜像引用字符串。

    Raises:
        ValueError: 仓库地址为空或引用包含非法字符。
    """
    repository = (image.repository or "").strip()
    tag = (image.tag or "").strip() or "latest"
    if not repository:
        raise ValueError("镜像仓库地址不能为空")
    reference = f"{repository}:{tag}"
    if not _IMAGE_REF_SAFE_RE.match(reference):
        raise ValueError(f"镜像引用包含非法字符: {reference!r}")
    return reference


def _summarize_vulnerabilities(payload: dict | list) -> dict[str, int]:
    """从 Trivy JSON 输出汇总各严重等级漏洞计数。

    Args:
        payload: 解析后的 Trivy JSON 字典或结果列表。

    Returns:
        包含漏洞总数及各严重等级计数的字典。
    """
    counts = {
        SEVERITY_CRITICAL: 0,
        SEVERITY_HIGH: 0,
        SEVERITY_MEDIUM: 0,
        SEVERITY_LOW: 0,
    }
    results: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        raw_results = payload.get("Results")
        if isinstance(raw_results, list):
            results = raw_results
    elif isinstance(payload, list):
        results = payload

    for result in results:
        if not isinstance(result, dict):
            continue
        vulns = result.get("Vulnerabilities")
        if not isinstance(vulns, list):
            continue
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            severity = str(vuln.get("Severity") or "").upper()
            if severity in counts:
                counts[severity] += 1

    total = sum(counts.values())
    return {
        "total_vulnerabilities": total,
        "critical_count": counts[SEVERITY_CRITICAL],
        "high_count": counts[SEVERITY_HIGH],
        "medium_count": counts[SEVERITY_MEDIUM],
        "low_count": counts[SEVERITY_LOW],
    }


def _persist_scan(image_id: str, **fields: Any) -> None:
    """将扫描结果原子写入数据库（仅更新扫描相关字段）。

    Args:
        image_id: 目标容器镜像 ID。
        **fields: 待更新的扫描状态、时间戳或漏洞计数字段。
    """
    update_fields = list(fields.keys()) + ["updated_at"]
    with transaction.atomic():
        image = ContainerImage.objects.select_for_update().filter(id=image_id).first()
        if not image:
            return
        if "scan_status" in fields:
            image.scan_status = fields["scan_status"]
        if "scan_timestamp" in fields:
            image.scan_timestamp = fields["scan_timestamp"]
        if "total_vulnerabilities" in fields:
            image.total_vulnerabilities = fields["total_vulnerabilities"]
        if "critical_count" in fields:
            image.critical_count = fields["critical_count"]
        if "high_count" in fields:
            image.high_count = fields["high_count"]
        if "medium_count" in fields:
            image.medium_count = fields["medium_count"]
        if "low_count" in fields:
            image.low_count = fields["low_count"]
        image.save(update_fields=update_fields)


def _mark_running(image_id: str) -> ContainerImage | None:
    """原子地将镜像扫描状态标记为 running 并返回镜像实例。

    Args:
        image_id: 目标容器镜像 ID。

    Returns:
        找到的 ``ContainerImage`` 实例，不存在时返回 ``None``。
    """
    with transaction.atomic():
        image = ContainerImage.objects.select_for_update().filter(id=image_id).first()
        if not image:
            return None
        image.scan_status = "running"
        image.save(update_fields=["scan_status", "updated_at"])
        return image


def _execute_trivy(binary: str, image_ref: str, timeout: int) -> subprocess.CompletedProcess:
    """以参数列表形式执行 trivy（绝不使用 shell=True）。

    Args:
        binary: Trivy 可执行文件路径。
        image_ref: 校验后的镜像引用。
        timeout: 子进程超时秒数。

    Returns:
        ``subprocess.CompletedProcess`` 执行结果对象。
    """
    command = [binary, "image", "--format=json", "--quiet", image_ref]
    return subprocess.run(  # noqa: S603 - 参数列表，无 shell 注入风险
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def scan(image_id: str) -> dict[str, Any]:
    """对指定镜像执行 Trivy 漏洞扫描。

    返回包含 ``scan_status`` 与漏洞计数的结果字典。任何异常都会被吞掉并写入
    ``scan_status='failed'``，不会抛出。

    Args:
        image_id: 目标容器镜像 ID。

    Returns:
        包含 ``scan_status`` 以及漏洞计数或错误信息的字典。
    """
    binary = _trivy_binary()
    if not binary:
        Log.warning("Trivy 二进制未安装，跳过镜像漏洞扫描")
        _persist_scan(
            image_id,
            scan_status="skipped",
            scan_timestamp=timezone.now(),
        )
        return {"scan_status": "skipped"}

    image = _mark_running(image_id)
    if not image:
        return {"scan_status": "failed", "error": "image not found"}

    try:
        image_ref = _build_image_ref(image)
    except ValueError as exc:
        Log.error(f"构造扫描镜像引用失败: {exc}")
        _persist_scan(
            image_id,
            scan_status="failed",
            scan_timestamp=timezone.now(),
        )
        return {"scan_status": "failed", "error": str(exc)}

    timeout = _scan_timeout()
    try:
        completed = _execute_trivy(binary, image_ref, timeout)
    except subprocess.TimeoutExpired:
        Log.error(f"Trivy 扫描超时: {image_ref}")
        _persist_scan(
            image_id,
            scan_status="failed",
            scan_timestamp=timezone.now(),
        )
        return {"scan_status": "failed", "error": "timeout"}
    except FileNotFoundError:
        # which() 命中后理论上不会触发，但保险起见兜底
        Log.error("Trivy 二进制运行时丢失，跳过镜像漏洞扫描")
        _persist_scan(
            image_id,
            scan_status="skipped",
            scan_timestamp=timezone.now(),
        )
        return {"scan_status": "skipped"}
    except Exception as exc:  # noqa: BLE001 - 任何异常都不能让请求/worker 崩溃
        Log.error(f"Trivy 扫描执行失败: {exc}")
        _persist_scan(
            image_id,
            scan_status="failed",
            scan_timestamp=timezone.now(),
        )
        return {"scan_status": "failed", "error": str(exc)}

    if completed.returncode != 0:
        stderr_text = (completed.stderr or b"").decode("utf-8", errors="replace")[-2000:]
        Log.error(f"Trivy 扫描失败 (rc={completed.returncode}): {stderr_text}")
        _persist_scan(
            image_id,
            scan_status="failed",
            scan_timestamp=timezone.now(),
        )
        return {"scan_status": "failed", "error": stderr_text}

    stdout_text = (completed.stdout or b"").decode("utf-8", errors="replace")
    try:
        payload = json.loads(stdout_text or "{}")
    except json.JSONDecodeError as exc:
        Log.error(f"Trivy JSON 解析失败: {exc}")
        _persist_scan(
            image_id,
            scan_status="failed",
            scan_timestamp=timezone.now(),
        )
        return {"scan_status": "failed", "error": "invalid json"}

    summary = _summarize_vulnerabilities(payload)
    summary["scan_status"] = "completed"
    summary["scan_timestamp"] = timezone.now()
    _persist_scan(image_id, **summary)
    return {**summary, "scan_status": "completed"}
