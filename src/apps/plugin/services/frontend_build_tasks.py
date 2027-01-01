"""外置插件前端预编译任务：经独立 Worker 隔离构建并持久化构建状态与失败原因。"""
from __future__ import annotations

import time
from typing import Any

from src.apps.plugin.core.frontend_builder import (
    FrontendBuildResult,
    build_plugin_frontend,
)
from src.apps.plugin.services.runtime_events import publish_plugin_updated
from src.util.logger import Log

PLUGIN_FRONTEND_BUILD_TASK_TYPE = "plugin.frontend.build"


def persist_frontend_build_status(plugin_id: str, result: FrontendBuildResult) -> dict[str, Any]:
    """将插件前端构建结果写入 Plugin.install_source 与最新 PluginBuildArtifact。"""
    status = "skipped" if not result.has_frontend else ("ready" if result.ok else "failed")
    record = {
        "status": status,
        "has_frontend": result.has_frontend,
        "build_hash": result.build_hash,
        "entries_count": result.entries_count,
        "chunks_count": result.chunks_count,
        "files_count": result.files_count,
        "duration_ms": result.duration_ms,
        "error": result.error,
        "built_at": round(time.time(), 3),
    }
    try:
        from src.apps.plugin.models import Plugin as PluginModel
        from src.apps.plugin.models import PluginBuildArtifact

        plugin = PluginModel.objects.filter(name=plugin_id).first()
        if plugin is not None:
            install_source = dict(plugin.install_source or {})
            install_source["frontend_build"] = record
            PluginModel.objects.filter(pk=plugin.pk).update(install_source=install_source)
            artifact = (
                PluginBuildArtifact.objects.filter(plugin=plugin)
                .order_by("-created_at")
                .first()
            )
            if artifact is not None:
                meta = dict(artifact.build_metadata or {})
                meta["frontend_build"] = record
                PluginBuildArtifact.objects.filter(pk=artifact.pk).update(build_metadata=meta)
    except Exception as exc:
        Log.warning(f"[PluginFrontendBuild] 持久化插件 {plugin_id} 前端构建状态失败: {exc}")
    return record


def execute_plugin_frontend_build_task(payload: dict[str, Any]) -> dict[str, Any]:
    """Worker 执行入口：在独立 Worker 进程中隔离构建外置插件前端并回写状态。"""
    plugin_id = str(payload.get("plugin_id") or "").strip()
    plugin_dir = str(payload.get("plugin_dir") or "").strip()
    if not plugin_id or not plugin_dir:
        raise ValueError("plugin_id 与 plugin_dir 不能为空")

    result = build_plugin_frontend(plugin_dir, plugin_id=plugin_id)
    record = persist_frontend_build_status(plugin_id, result)
    if result.ok and result.has_frontend:
        publish_plugin_updated(
            plugin_id,
            build_hash=result.build_hash,
            reason="frontend_built",
        )
    elif not result.ok:
        Log.error(f"[PluginFrontendBuild] 插件 {plugin_id} 前端构建失败: {result.error}")
    return record


def enqueue_plugin_frontend_build(plugin_id: str, plugin_dir: str) -> str | None:
    """向外置插件构建队列投递独立 Worker 任务；队列不可用时返回 None 供调用方回退同步隔离构建。"""
    try:
        from src.apps.workers.task_queue import TaskQueue

        task_id = TaskQueue.enqueue(
            "default", PLUGIN_FRONTEND_BUILD_TASK_TYPE,
            {"plugin_id": plugin_id, "plugin_dir": plugin_dir},
            coalesce_key=f"plugin-frontend-build:{plugin_id}",
        )
        return str(task_id) if task_id else None
    except Exception as exc:
        Log.warning(f"[PluginFrontendBuild] 投递独立 Worker 构建任务失败，将回退同步隔离构建: {exc}")
        return None
