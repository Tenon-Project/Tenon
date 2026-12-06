"""集群任务执行批次聚合服务

提供批次创建、结果聚合、趋势查询和输出差异对比能力。
"""
from __future__ import annotations

from collections import Counter
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from src.apps.group.group_task.models import Group_Task_Audit, GroupTask, GroupTaskRunBatch
from src.util.logger import Log


def create_batch_for_task(task: GroupTask, trigger_source: str = "cron") -> GroupTaskRunBatch:
    """为一次任务触发创建执行批次记录"""
    batch = GroupTaskRunBatch.objects.create(
        group_task=task,
        trigger_source=trigger_source,
    )
    Log.info(f"[BatchAgg] 创建批次 {batch.uuid} 任务={task.name} 来源={trigger_source}")
    return batch


def link_audits_to_batch(batch: GroupTaskRunBatch, audit_ids: list) -> int:
    """将一批审计记录关联到批次，返回关联数量"""
    if not audit_ids:
        return 0
    updated = Group_Task_Audit.objects.filter(
        uuid__in=audit_ids, run_batch__isnull=True
    ).update(run_batch=batch)
    return updated


@transaction.atomic
def finalize_batch(batch: GroupTaskRunBatch) -> GroupTaskRunBatch:
    """聚合批次下所有审计记录的统计数据并写入批次

    在所有节点执行完成后调用（由 task scheduler / command bus 回调触发）。
    使用 select_for_update 保证并发安全。
    """
    batch = GroupTaskRunBatch.objects.select_for_update().get(pk=batch.pk)

    audits = Group_Task_Audit.objects.filter(run_batch=batch)
    total = audits.count()
    if total == 0:
        batch.total_nodes = 0
        batch.ok_count = 0
        batch.fail_count = 0
        batch.completed_at = timezone.now()
        batch.save(update_fields=[
            "total_nodes", "ok_count", "fail_count", "completed_at",
            "avg_duration_ms", "dominant_hash", "dominant_hash_count",
        ])
        return batch

    ok = 0
    fail = 0
    hash_counter: Counter[str] = Counter()
    durations: list[int] = []

    for audit in audits.iterator():
        # 判断成功：returncode == 0 或 status 为成功类字符串
        _ok = False
        if audit.returncode is not None:
            _ok = audit.returncode == 0
        else:
            _ok = str(audit.status).lower() in ("success", "ok", "0", "true", "完成")
        if _ok:
            ok += 1
        else:
            fail += 1

        if audit.duration_ms is not None:
            durations.append(audit.duration_ms)

        if audit.stdout_hash:
            hash_counter[audit.stdout_hash] += 1

    dominant_hash = ""
    dominant_hash_count = 0
    if hash_counter:
        dominant_hash, dominant_hash_count = hash_counter.most_common(1)[0]

    avg_dur = int(sum(durations) / len(durations)) if durations else None

    batch.total_nodes = total
    batch.ok_count = ok
    batch.fail_count = fail
    batch.avg_duration_ms = avg_dur
    batch.dominant_hash = dominant_hash
    batch.dominant_hash_count = dominant_hash_count
    batch.completed_at = timezone.now()
    batch.save(update_fields=[
        "total_nodes", "ok_count", "fail_count", "completed_at",
        "avg_duration_ms", "dominant_hash", "dominant_hash_count",
    ])

    Log.info(
        f"[BatchAgg] 批次 {batch.uuid} 聚合完成: "
        f"total={total} ok={ok} fail={fail} avg_dur={avg_dur}ms dom_hash={dominant_hash[:8]}"
    )
    return batch


def get_trend(task_uuid: str, days: int = 7) -> list[dict]:
    """获取指定任务近 N 天每日执行趋势

    返回列表，每项包含:
      - date: 日期字符串 (YYYY-MM-DD)
      - total: 当日执行总数
      - ok: 成功数
      - fail: 失败数
      - avg_duration_ms: 平均耗时
    """
    now = timezone.now()
    start = now - timedelta(days=days)

    # 按天聚合 Group_Task_Audit 记录
    audits = Group_Task_Audit.objects.filter(
        group_task_id=task_uuid,
        start_time__gte=start,
    ).order_by("start_time")

    buckets: dict[str, dict] = {}
    for i in range(days):
        d = (start + timedelta(days=i)).strftime("%Y-%m-%d")
        buckets[d] = {"date": d, "total": 0, "ok": 0, "fail": 0, "durations": []}

    for audit in audits.iterator():
        day = audit.start_time.strftime("%Y-%m-%d")
        if day not in buckets:
            continue
        bucket = buckets[day]
        bucket["total"] += 1

        _ok = False
        if audit.returncode is not None:
            _ok = audit.returncode == 0
        else:
            _ok = str(audit.status).lower() in ("success", "ok", "0", "true", "完成")
        if _ok:
            bucket["ok"] += 1
        else:
            bucket["fail"] += 1

        if audit.duration_ms is not None:
            bucket["durations"].append(audit.duration_ms)

    result = []
    for d in sorted(buckets.keys()):
        b = buckets[d]
        avg_dur = int(sum(b["durations"]) / len(b["durations"])) if b["durations"] else None
        result.append({
            "date": d,
            "total": b["total"],
            "ok": b["ok"],
            "fail": b["fail"],
            "avg_duration_ms": avg_dur,
        })
    return result


def get_batch_diff(batch_id: str | GroupTaskRunBatch) -> dict:
    """获取批次内各节点输出差异

    返回:
      - batch: 批次摘要信息
      - clusters: 按 stdout_hash 聚类的输出簇列表
        - hash: 输出 hash
        - count: 该簇节点数
        - nodes: 节点列表 [{node_uuid, returncode, duration_ms, stdout_excerpt}]
      - diff_summary: 总节点数 / 簇数 / 是否存在差异
    """
    if isinstance(batch_id, GroupTaskRunBatch):
        batch = batch_id
    else:
        try:
            batch = GroupTaskRunBatch.objects.select_related("group_task").get(pk=batch_id)
        except GroupTaskRunBatch.DoesNotExist:
            return {"error": "批次不存在"}

    audits = Group_Task_Audit.objects.filter(run_batch=batch).select_related("node")

    clusters_map: dict[str, list[dict]] = {}
    no_hash_nodes: list[dict] = []

    for audit in audits.iterator():
        node_info = {
            "node_uuid": str(audit.node_id),
            "node_name": audit.node.name if audit.node else "",
            "returncode": audit.returncode,
            "duration_ms": audit.duration_ms,
            "stdout_excerpt": (audit.stdout_excerpt or "")[:512],
            "stderr_excerpt": (audit.stderr_excerpt or "")[:256],
        }
        if audit.stdout_hash:
            clusters_map.setdefault(audit.stdout_hash, []).append(node_info)
        else:
            no_hash_nodes.append(node_info)

    clusters = []
    for h, nodes in sorted(clusters_map.items(), key=lambda x: -len(x[1])):
        clusters.append({
            "hash": h,
            "count": len(nodes),
            "nodes": nodes,
        })

    # 无 hash 的节点单独成簇
    if no_hash_nodes:
        clusters.append({
            "hash": "",
            "count": len(no_hash_nodes),
            "nodes": no_hash_nodes,
        })

    total_nodes = sum(c["count"] for c in clusters)
    cluster_count = len(clusters)

    return {
        "batch": {
            "uuid": str(batch.uuid),
            "task_name": batch.group_task.name if batch.group_task else "",
            "trigger_source": batch.trigger_source,
            "started_at": batch.started_at.isoformat() if batch.started_at else None,
            "completed_at": batch.completed_at.isoformat() if batch.completed_at else None,
            "total_nodes": batch.total_nodes,
            "ok_count": batch.ok_count,
            "fail_count": batch.fail_count,
            "avg_duration_ms": batch.avg_duration_ms,
            "dominant_hash": batch.dominant_hash,
            "dominant_hash_count": batch.dominant_hash_count,
        },
        "clusters": clusters,
        "diff_summary": {
            "total_nodes": total_nodes,
            "cluster_count": cluster_count,
            "has_diff": cluster_count > 1,
            "dominant_hash": batch.dominant_hash,
            "dominant_ratio": (
                round(batch.dominant_hash_count / total_nodes, 4) if total_nodes > 0 else 0
            ),
        },
    }
