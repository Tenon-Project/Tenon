"""预热管理只读投影，输出任务上下文而不暴露下载凭据或内部 URL。"""
from __future__ import annotations

import re
from django.db.models import Count, Q, QuerySet
from packaging.requirements import InvalidRequirement, Requirement
from src.apps.package_proxy.models import PreheatJob, PreheatItem
from src.apps.package_proxy.services.preheats import source_host
from src.apps.package_proxy.services.requirements import parse_requirements_text

_STAGES = {"resolve_requirements", "resolver", "resolve_index", "fetch_file", "read_cache", "verify_file", "capacity_check", "publish_file"}
_SAFE_PACKAGE = re.compile(r"^[a-zA-Z0-9._+-]{1,200}$")
_SAFE_FILENAME = re.compile(r"^[a-zA-Z0-9._+!%=-]{1,400}$")


def failure_code(value: str) -> str:
    """映射稳定、脱敏的技术类别；不返回原始网络异常文本。"""
    if not value:
        return ""
    value = value.lower()
    if "worker_interrupted" in value or "worker 中断" in value:
        return "worker_interrupted"
    if "timeout" in value or "超时" in value or "timed out" in value:
        return "timeout"
    if "capacity" in value or "容量" in value or "空间" in value:
        return "capacity"
    if "no matching" in value or "解析失败" in value or "未产出" in value or "清单" in value or "平台配置" in value:
        return "dependency_resolution"
    if "源组" in value or "镜像" in value or "origin" in value or "notfound" in value:
        return "source_unavailable"
    if "unavailable" in value or "storage" in value or "s3" in value or "文件登记" in value:
        return "storage_unavailable"
    if "enqueue" in value:
        return "queue_unavailable"
    if "checksum" in value or "摘要" in value or "校验" in value:
        return "verification_failed"
    if "connect" in value or "rangeunavailable" in value or "remoteprotocolerror" in value or "502" in value or "503" in value or "限流" in value:
        return "source_unavailable"
    return "unknown"


def technical_code(value: str) -> str:
    """仅保留已知异常类型名供技术排查，不返回异常原文。"""
    known = ("ReadTimeout", "ConnectTimeout", "WriteTimeout", "PoolTimeout", "TimeoutExpired",
             "ConnectError", "HTTPStatusError", "PackageNotFound", "CapacityError", "StorageError",
             "CatalogError", "UpstreamError", "PreheatError", "RangeUnavailable", "RemoteProtocolError")
    return next((name for name in known if re.search(r"\b" + name + r"\b", value or "")), "")


def summary_query() -> QuerySet:
    """按单个查询获取文件总数及逐状态数量。"""
    return PreheatJob.objects.select_related("group").annotate(
        files_total=Count("items"),
        files_ready=Count("items", filter=Q(items__result__in=(PreheatItem.RESULT_SUCCEEDED, PreheatItem.RESULT_SKIPPED))),
        files_failed=Count("items", filter=Q(items__result=PreheatItem.RESULT_FAILED)),
    )


def _requirements(job: PreheatJob) -> tuple[list[dict], list[str]]:
    """提取任务依赖的脱敏展示行（包名/版本约束/直链标志）与来源 host。"""
    try:
        parsed = parse_requirements_text(job.requirements_text)
    except ValueError:
        return [], []
    rows = []
    for item in parsed.requirements:
        # 仅展示包名、PEP 440 版本约束；不展示直链、marker 内容或哈希。
        version = ""
        if not item.direct_url:
            try:
                version = str(Requirement(re.split(r"\s+--hash\b", item.raw_line, maxsplit=1)[0]).specifier)[:100]
            except InvalidRequirement:
                version = ""
        if _SAFE_PACKAGE.fullmatch(item.name):
            rows.append({"name": item.name, "version": version, "direct": bool(item.direct_url)})
    hosts = sorted({source_host(url) for url in (*parsed.index_urls, *parsed.extra_index_urls, *parsed.find_links_urls, *parsed.direct_urls)} - {""})
    return rows, hosts


def _progress(job: PreheatJob) -> dict:
    """把任务进度投影为脱敏字典（阶段/包名/文件名/字节数/错误码）。"""
    raw = job.progress_json if isinstance(job.progress_json, dict) else {}
    stage = raw.get("stage", "")
    package = str(raw.get("package", ""))
    filename = str(raw.get("filename", ""))
    host = str(raw.get("source", ""))
    progress = {
        "stage": stage if stage in _STAGES else "",
        "package": package if _SAFE_PACKAGE.fullmatch(package) else "",
        "filename": filename if _SAFE_FILENAME.fullmatch(filename) else "",
        "source": host if _SAFE_PACKAGE.fullmatch(host) else "",
        "group": str(raw.get("group", ""))[:200],
        "downloaded_bytes": raw.get("downloaded_bytes", 0) if type(raw.get("downloaded_bytes")) is int else 0,
        "total_bytes": raw.get("total_bytes", 0) if type(raw.get("total_bytes")) is int else 0,
        "error_code": failure_code(str(raw.get("error_code", ""))),
    }
    if job.status in ("resolving", "downloading") and stage == "fetch_file":
        from django.utils import timezone
        from django.utils.dateparse import parse_datetime
        try:
            sampled_at = parse_datetime(raw.get("sampled_at", "")) if isinstance(raw.get("sampled_at"), str) else None
        except ValueError:
            sampled_at = None
        received = raw.get("received_bytes")
        bps = raw.get("download_bps")
        if type(received) is int and received >= 0:
            progress["received_bytes"] = min(received, progress["total_bytes"]) if progress["total_bytes"] else received
        if sampled_at and timezone.is_aware(sampled_at) and 0 <= (timezone.now() - sampled_at).total_seconds() <= 3 and type(bps) in (int, float) and 0 <= bps < 2**40:
            progress.update(download_bps=bps, sampled_at=sampled_at.isoformat())
            workers = raw.get("download_workers")
            if type(workers) is int and 1 <= workers <= 32:
                progress["download_workers"] = workers
        progress["shared"] = bool(raw.get("shared"))
    return progress


def plugin_progress(job: PreheatJob) -> dict:
    progress = _progress(job)
    error = failure_code(job.failure_reason) if job.failure_reason else ""
    items = [
        {"canonical_name": i.canonical_name if _SAFE_PACKAGE.fullmatch(i.canonical_name) else "",
         "filename": i.filename if _SAFE_FILENAME.fullmatch(i.filename) else "",
         "result": i.result, "failure_code": failure_code(i.failure_reason)}
        for i in job.items.only("canonical_name", "filename", "result", "failure_reason").order_by("filename")
    ]
    return {
        "progress": {k: v for k, v in progress.items() if k not in {"source", "group"}},
        "failure_code": error, "items": items,
        **_failure_details(job.progress_json, job.status in {"failed", "partial"}),
    }


def plugin_display_names(plugin_ids: set[str]) -> dict[str, str]:
    """从持久化插件清单批量取得名称，未安装的历史插件保留其标识。"""
    from src.apps.plugin.models import Plugin

    names = {pid: pid for pid in plugin_ids}
    for pid, manifest in Plugin.objects.filter(name__in=plugin_ids).values_list("name", "manifest"):
        label = manifest.get("name") if isinstance(manifest, dict) else None
        if isinstance(label, str) and label.strip():
            names[pid] = label
    return names


def requester_names(jobs: list[PreheatJob]) -> dict[str, str]:
    """批量解析实名用户和插件清单显示名称。"""
    from src.apps.user_manager.models import User

    def user_id(job):
        raw = job.requested_by
        if job.plugin_id and raw.startswith(f"plugin:{job.plugin_id}:user:"):
            raw = raw.removeprefix(f"plugin:{job.plugin_id}:user:")
        return int(raw) if raw.isdecimal() and 0 < int(raw) < 2**31 else None

    ids = {uid for job in jobs if (uid := user_id(job)) is not None}
    users = dict(User.objects.filter(pk__in=ids).values_list("pk", "userName"))
    plugin_ids = {job.plugin_id for job in jobs if job.plugin_id}
    plugins = plugin_display_names(plugin_ids)
    names = {}
    for job in jobs:
        name = users.get(user_id(job), "")
        if job.plugin_id:
            plugin_name = plugins.get(job.plugin_id, job.plugin_id)
            names[job.requested_by] = f"{plugin_name} · {name}" if name else plugin_name
        elif name:
            names[job.requested_by] = name
    return names


def job_summary(job: PreheatJob, *, detail: bool = False, requester_name: str = "") -> dict:
    """生成列表/详情共用的可读任务摘要；历史无阶段数据时保持未知。"""
    requirements, hosts = _requirements(job)
    progress = _progress(job)
    raw_progress = job.progress_json if isinstance(job.progress_json, dict) else {}
    raw_target = job.target if isinstance(job.target, dict) else {}
    target = {k: str(raw_target.get(k, ""))[:80] for k in ("platform", "architecture", "python_version", "glibc_version")}
    source_group = job.group.name if job.group_id else progress["group"]
    error = (progress["error_code"] or failure_code(job.failure_reason) or "unknown") if job.status in ("failed", "partial") else ""
    data = {
        "job_id": str(job.id), "status": job.status, "requested_by": job.requested_by,
        "requested_by_display": requester_name or job.requested_by,
        "project_id": job.project_id, "plugin_id": job.plugin_id, "attempt_count": job.attempt_count,
        "created_at": job.created_at.isoformat(), "updated_at": job.updated_at.isoformat(),
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
        "requirements": requirements if detail else requirements[:3], "requirement_count": len(requirements),
        "target": target, "source_group": source_group, "source_hosts": hosts,
        "progress": progress, "file_total": job.files_total, "file_ready": job.files_ready,
        "file_failed": job.files_failed, "failure_code": error, "failure_reason": error,
        "technical_code": technical_code(str(raw_progress.get("error_code", "")) + " " + job.failure_reason) if error else "",
        "can_cancel": job.status in ("queued", "resolving", "downloading"),
        "can_retry": job.status in ("failed", "partial"),
    }
    if detail:
        data.update(_failure_details(raw_progress, bool(error)))
        data["items"] = [
            {"id": str(item.pk), "canonical_name": item.canonical_name,
             "filename": item.filename, "result": item.result,
             "failure_code": failure_code(item.failure_reason), "failure_reason": failure_code(item.failure_reason),
             "size_bytes": item.artifact.size_bytes if item.artifact else 0,
             "source": source_host(item.artifact.source_url) if item.artifact else ""}
            for item in job.items.select_related("artifact").order_by("canonical_name", "filename")
        ]
    return data


def _failure_details(progress, failed):
    diagnostic = progress.get("diagnostic") if isinstance(progress, dict) else None
    if not failed or not isinstance(diagnostic, dict) or diagnostic.get("kind") not in (
        "missing_distribution", "dependency_conflict", "resolver_failed",
    ):
        return {}
    data = {"failure_kind": diagnostic["kind"]}
    terms = diagnostic.get("terms", [])
    if isinstance(terms, list):
        data["failure_detail"] = "\n".join(term for term in terms[:6] if isinstance(term, str)
            and len(term) <= 400 and re.fullmatch(r"[A-Za-z0-9._+!\[\],=<>~* →-]+", term))
    if type(diagnostic.get("exit_code")) is int and -255 <= diagnostic["exit_code"] <= 255:
        data["failure_exit_code"] = diagnostic["exit_code"]
    return data
