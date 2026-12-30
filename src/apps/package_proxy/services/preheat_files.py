"""按预热任务持有中央缓存文件并签发下载地址。"""
import hashlib
import re

from django.db import transaction

from ..models import Artifact, ArtifactLock, PluginLockIntent, PreheatItem, PreheatJob
from .locks import lock_artifact
from .plugin_locks import request_files


def preheat_files(job: PreheatJob, operation: str) -> dict:
    if type(operation) is not str or operation not in {"lock", "sign", "release"} or not job.plugin_id:
        raise ValueError("预热文件操作无效")
    holder = f"{job.plugin_id}:preheat:{job.pk}"
    locks = ArtifactLock.objects.filter(holder_kind="plugin", holder_id=holder)
    if operation == "release":
        with transaction.atomic():
            dormant = PluginLockIntent.objects.filter(plugin_id=job.plugin_id, holder_id=holder).delete()[0]
            return {"removed": locks.delete()[0] + dormant}
    if job.status != PreheatJob.STATUS_SUCCEEDED:
        raise ValueError("预热未完成")
    files = []
    if request_files(job.plugin_id, holder, job.items.values_list("artifact_id", flat=True)):
        return {"status": "restoring", "files": []}
    with transaction.atomic():
        items = sorted(job.items.values_list("artifact_id", "filename", "result")[:513], key=lambda row: row[1])
        if not 1 <= len(items) <= 512 or len({name.lower() for _, name, _ in items}) != len(items):
            raise ValueError("预热文件清单无效")
        ids = [pk for pk, _, _ in items]
        query = Artifact.objects.filter(pk__in=ids).order_by("pk")
        if operation == "lock":
            query = query.select_for_update()
        artifacts = {a.pk: a for a in query}
        if operation == "sign" and set(locks.values_list("artifact_id", flat=True)) != set(ids):
            raise ValueError("预热文件未锁定")
        for pk, name, result in items:
            a = artifacts.get(pk)
            if (a is None or a.status != Artifact.STATUS_READY or not a.object_key
                    or result not in (PreheatItem.RESULT_SKIPPED, PreheatItem.RESULT_SUCCEEDED)
                    or name != a.original_filename or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,250}\.whl", name)
                    or not re.fullmatch("[0-9a-f]{64}", a.sha256) or a.size_bytes <= 0):
                raise ValueError("中央缓存中的 wheel 文件无效")
            files.append({"filename": name, "sha256": a.sha256, "size": a.size_bytes})
        if operation == "lock":
            for a in artifacts.values():
                lock_artifact(a, holder_kind="plugin", holder_id=holder)
    digest = hashlib.sha256("".join(
        f"{f['filename']}:{f['sha256']}:{f['size']}\n" for f in files
    ).encode()).hexdigest()
    if operation == "sign":
        from src.util.s3Utils import absolute_url, get_presigned_url
        for f, (pk, _, _) in zip(files, items, strict=True):
            url = absolute_url(get_presigned_url(artifacts[pk].object_key, expires=3600))
            if not url:
                raise ValueError("预热文件签名失败")
            f["presigned_url"] = url
    return {"sha256": digest, "files": files, "size_bytes": sum(f["size"] for f in files)}
