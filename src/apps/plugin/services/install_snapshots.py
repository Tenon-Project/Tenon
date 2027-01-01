"""插件安装证据去重和有限保留策略。"""
from __future__ import annotations

import hashlib
import json
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.plugin.models import Plugin, PluginInstallSnapshot, PluginInstallSnapshotIdentity
from src.apps.workers.task_queue import task_handler

RETENTION_TASK_TYPE = "plugin.install_snapshot.retention"
KEEP_RECENT = 20
KEEP_DAYS = 7
MAX_DELETE_PER_RUN = 50


def create_install_snapshot(*, plugin_id, **fields) -> PluginInstallSnapshot:
    """全量快照语义一致才复用；唯一身份由数据库保证，历史表无需重建。"""
    material = json.dumps(
        {"plugin": str(plugin_id), **fields}, sort_keys=True,
        ensure_ascii=False, separators=(",", ":"), allow_nan=False,
    )
    fingerprint = hashlib.sha256(material.encode("utf-8")).hexdigest()
    try:
        with transaction.atomic():
            # 同一插件的生命周期共享锁，避免并发安装和保留任务交叉。
            Plugin.objects.select_for_update().only("pk").get(pk=plugin_id)
            identity = PluginInstallSnapshotIdentity.objects.filter(pk=fingerprint).values_list(
                "snapshot_id", flat=True
            ).first()
            if identity is not None:
                return PluginInstallSnapshot.objects.defer("manifest", "permissions", "frontend_assets").get(pk=identity)
            snapshot = PluginInstallSnapshot.objects.create(plugin_id=plugin_id, **fields)
            PluginInstallSnapshotIdentity.objects.create(
                fingerprint=fingerprint, snapshot=snapshot, plugin_id=plugin_id,
                created_at=snapshot.created_at, rollback_protected=bool(snapshot.rollback_path),
            )
            return snapshot
    except IntegrityError:
        # 即使不同数据库的锁语义不同，唯一键冲突也回滚前面的快照写入。
        identity = PluginInstallSnapshotIdentity.objects.filter(pk=fingerprint).values_list(
            "snapshot_id", flat=True
        ).first()
        if identity is None:
            raise
        return PluginInstallSnapshot.objects.defer("manifest", "permissions", "frontend_assets").get(pk=identity)


def _bounded_limit(limit) -> int:
    return max(1, min(MAX_DELETE_PER_RUN, int(limit)))


def prune_install_snapshots(*, limit: int = MAX_DELETE_PER_RUN) -> int:
    """仅回收新身份表管理的无路径元数据；每插件保留最近20条及7天内全部。"""
    limit = _bounded_limit(limit)
    cutoff = timezone.now() - timedelta(days=KEEP_DAYS)
    removed = 0
    managed = PluginInstallSnapshotIdentity.objects.filter(rollback_protected=False)
    plugin_ids = list(managed.order_by("plugin_id").values_list("plugin_id", flat=True).distinct())
    for plugin_id in plugin_ids:
        with transaction.atomic():
            if not Plugin.objects.select_for_update().filter(pk=plugin_id).exists():
                continue
            scope = managed.filter(plugin_id=plugin_id)
            keep_ids = list(scope.order_by("-created_at", "-snapshot_id")
                            .values_list("snapshot_id", flat=True)[:KEEP_RECENT])
            victims = list(scope.filter(created_at__lt=cutoff)
                           .exclude(snapshot_id__in=keep_ids)
                           .order_by("created_at", "snapshot_id")
                           .values_list("snapshot_id", flat=True)[:limit - removed])
            if victims:
                # 再次约束非回滚路径以及新身份，绝不碰未迁移历史记录。
                _, details = PluginInstallSnapshot.objects.filter(
                    pk__in=victims, plugin_id=plugin_id, rollback_path="",
                    content_identity__isnull=False,
                ).delete()
                removed += details.get(PluginInstallSnapshot._meta.label, 0)
        if removed >= limit:
            break
    return removed


def legacy_runtime_marker_candidates(*, limit: int = MAX_DELETE_PER_RUN) -> list:
    """旧运行态标记每插件留一条，只返回有限数量 ID，不读取 manifest。"""
    limit = _bounded_limit(limit)
    victims = []
    for plugin_id, name in Plugin.objects.order_by("pk").values_list("pk", "name").iterator(chunk_size=100):
        scope = PluginInstallSnapshot.objects.filter(
            plugin_id=plugin_id, rollback_path=f"runtime-snapshot:{name}",
        )
        latest = scope.order_by("-created_at", "-id").values_list("id", flat=True).first()
        if latest is None:
            continue
        victims.extend(scope.exclude(pk=latest).order_by("created_at", "id")
                       .values_list("id", flat=True)[:limit - len(victims)])
        if len(victims) >= limit:
            break
    return victims


def prune_legacy_runtime_markers(*, limit: int = MAX_DELETE_PER_RUN) -> int:
    """经显式维护授权清理旧虚拟标记；保留最近一条及真实路径证据。"""
    with transaction.atomic():
        ids = legacy_runtime_marker_candidates(limit=limit)
        if not ids:
            return 0
        _, details = PluginInstallSnapshot.objects.filter(
            pk__in=ids, rollback_path__startswith="runtime-snapshot:",
        ).delete()
        return details.get(PluginInstallSnapshot._meta.label, 0)


@task_handler(RETENTION_TASK_TYPE)
def handle_snapshot_retention(payload: dict) -> dict[str, int]:
    if payload != {}:
        raise ValueError("快照保留任务载荷必须为空对象")
    return {"removed": prune_install_snapshots()}
