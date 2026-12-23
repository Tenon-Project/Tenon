"""按源组和配置版本隔离的 Simple 项目页。"""

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from src.apps.package_proxy.models import Artifact, ProjectSnapshot
from src.apps.workers.task_queue import TaskQueue
from . import health, simple_index, upstream


def key(snapshot, revision):
    return f"pip_index:{snapshot.pk}:{revision}"


def lookup(snapshot, revision):
    name = key(snapshot, revision)
    value = cache.get(name)
    if value is not None:
        return value
    if cache.add(name + ":pending", True, timeout=90):
        def enqueue():
            try:
                TaskQueue.enqueue("package_index", "package_proxy:index", {
                    "snapshot_id": str(snapshot.pk), "revision": revision,
                })
            except Exception:
                cache.delete(name + ":pending")
                raise
        transaction.on_commit(enqueue)
    return {"pending": True}


def refresh(snapshot_id, revision):
    snapshot = ProjectSnapshot.objects.select_related("group").filter(
        pk=snapshot_id, group__enabled=True, group__policy_revision=revision,
    ).first()
    if snapshot is None:
        return {"stale": True}
    name = key(snapshot, revision)
    try:
        # 混合源组（如 CUDA 专用组同时登记 pytorch 与 pypi 镜像）里，单个
        # 镜像各自只收录一部分包（pypi 无 +cu128 变体、pytorch 通道无纯
        # PyPI 依赖）。只从单镜像刷新会把快照文件集错误收窄：pypi 覆盖
        # torch 页时 +cu128 文件从返回列表消失，wheelhouse 构建随即报
        # versions: none。这里聚合组内全部可用镜像的项目页，取文件并集
        # 存入快照（_store 本就是增量合并语义，不做删除）。
        merged: list = []
        candidates = health.ranked_mirrors(snapshot.group)
        any_success = False
        any_failure = not candidates
        for mirror in candidates:
            try:
                response = health.fetch_one(mirror, snapshot.canonical_name)
            except upstream.PackageNotFound:
                continue
            except (upstream.UpstreamError, simple_index.SimpleIndexError):
                any_failure = True
                continue
            any_success = True
            merged.extend((entry, mirror) for entry in response.page.files)
        if any_success:
            result = {"files": _store(snapshot, merged, revision)}
        elif any_failure:
            result = {"offline": True}
        else:
            result = {"missing": True}
        cache.set(name, result, timeout=60 if "files" in result else 10)
        return {"count": len(result.get("files", []))}
    finally:
        cache.delete(name + ":pending")


@transaction.atomic
def _store(snapshot, entries, revision):
    rows = {}
    for entry, source in entries:
        if not entry.filename or len(entry.filename) > 400 or len(entry.url) > 1000:
            continue
        rows.setdefault(entry.filename, (entry, source))
    Artifact.objects.bulk_create([
        Artifact(
            snapshot=snapshot, group=snapshot.group, original_filename=filename,
            kind=Artifact.KIND_WHEEL if filename.endswith(".whl") else Artifact.KIND_SDIST,
            source_url=entry.url, source_mirror=source, sha256=entry.hashes.get("sha256", ""),
        )
        for filename, (entry, source) in rows.items()
    ], ignore_conflicts=True, batch_size=250)
    files = []
    changed = []
    for artifact in snapshot.artifacts.all():
        row = rows.get(artifact.original_filename)
        if not row:
            continue
        entry, source = row
        sha = entry.hashes.get("sha256", "")
        if artifact.sha256 and sha and sha != artifact.sha256:
            continue
        if artifact.status == Artifact.STATUS_MISSING and (sha or artifact.source_url == entry.url):
            if artifact.source_url != entry.url or artifact.source_mirror_id != (source.pk if source else None) or sha and not artifact.sha256:
                artifact.source_mirror = source
                artifact.source_url = entry.url
                artifact.sha256 = sha or artifact.sha256
                changed.append(artifact)
        files.append({
            "filename": entry.filename, "hashes": dict(entry.hashes),
            "requires_python": entry.requires_python or "", "yanked": bool(entry.yanked),
            "yanked_reason": entry.yanked_reason or "",
        })
    if changed:
        Artifact.objects.filter(status=Artifact.STATUS_MISSING).bulk_update(changed, ["source_url", "source_mirror", "sha256"], batch_size=250)
    ProjectSnapshot.objects.filter(pk=snapshot.pk).update(policy_revision=revision, refreshed_at=timezone.now())
    return files
