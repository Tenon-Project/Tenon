"""插件安装周期内的缓存锁和保留数据的文件引用。"""
from functools import partial

from django.db import transaction
from django.db.models import Q

from ..models import Artifact, ArtifactLock, PluginLockIntent


def on_install(sender, instance, created, raw, **kwargs):
    if created and not raw:
        restore_plugin(instance.name)


def on_uninstall(sender, instance, **kwargs):
    suspend_plugin(instance.name)


def _locks(plugin_id):
    return ArtifactLock.objects.filter(
        Q(holder_id=plugin_id) | Q(holder_id__startswith=f"{plugin_id}:preheat:"),
        holder_kind="plugin",
    )


@transaction.atomic
def forget_plugin(plugin_id):
    _locks(plugin_id).delete()
    PluginLockIntent.objects.filter(plugin_id=plugin_id).delete()


@transaction.atomic
def suspend_plugin(plugin_id):
    locks = _locks(plugin_id)
    ids = list(locks.values_list("artifact_id", flat=True))
    list(Artifact.objects.select_for_update().filter(pk__in=ids).order_by("pk").values_list("pk", flat=True))
    PluginLockIntent.objects.filter(plugin_id=plugin_id, requested=True).update(requested=False)
    PluginLockIntent.objects.bulk_create([
        PluginLockIntent(plugin_id=plugin_id, artifact_id=key, holder_id=owner, sha256=sha)
        for key, owner, sha in locks.values_list("artifact_id", "holder_id", "artifact__sha256")
    ], ignore_conflicts=True)
    locks.delete()


def _activate(intents):
    rows = list(intents.select_for_update().order_by("pk"))
    if not rows:
        return
    ArtifactLock.objects.bulk_create([
        ArtifactLock(artifact_id=row.artifact_id, holder_kind="plugin", holder_id=row.holder_id)
        for row in rows
    ], ignore_conflicts=True)
    PluginLockIntent.objects.filter(pk__in=[row.pk for row in rows]).delete()


@transaction.atomic
def restore_plugin(plugin_id):
    from django.db.models import F

    intents = PluginLockIntent.objects.filter(plugin_id=plugin_id)
    ids = list(intents.values_list("artifact_id", flat=True))
    ready = list(Artifact.objects.select_for_update().filter(
        pk__in=ids, status=Artifact.STATUS_READY,
    ).order_by("pk").values_list("pk", flat=True))
    _activate(intents.filter(artifact_id__in=ready, sha256=F("artifact__sha256")))


def restore_requested(artifact_id, sha256):
    _activate(PluginLockIntent.objects.filter(artifact_id=artifact_id, sha256=sha256, requested=True))


def _enqueue(claim):
    from src.apps.workers.task_queue import TaskQueue
    from .catalog import fail_attempt

    try:
        TaskQueue.enqueue("package_download", "package_proxy:stream",
            {"attempt_id": str(claim.attempt.pk)}, idempotency_key=f"pip-stream:{claim.attempt.pk}")
    except Exception:
        fail_attempt(claim.artifact, generation=claim.generation, reason="enqueue")
        raise


@transaction.atomic
def request_files(plugin_id, holder_id, artifact_ids):
    from src.apps.plugin.models import Plugin
    from .catalog import claim_download

    intents = PluginLockIntent.objects.filter(
        plugin_id=plugin_id, holder_id=holder_id, artifact_id__in=artifact_ids,
    )
    ids = list(intents.values_list("artifact_id", flat=True))
    if not ids:
        return False
    if not Plugin.objects.select_for_update().filter(name=plugin_id).exclude(status="uninstalling").exists():
        raise ValueError("插件未安装")
    pending = False
    for artifact in Artifact.objects.select_for_update().filter(pk__in=ids).order_by("pk"):
        reference = intents.filter(artifact=artifact).select_for_update().first()
        if reference is None:
            continue
        if reference.sha256 != artifact.sha256:
            raise ValueError("依赖文件摘要已变化")
        if artifact.status == Artifact.STATUS_READY:
            _activate(intents.filter(artifact=artifact))
            continue
        if not artifact.source_url:
            raise ValueError("文件缺少可用来源，请重新预热")
        reference.requested = True
        reference.save(update_fields=["requested"])
        claim = claim_download(artifact, holder="online")
        if claim and not claim.already_ready:
            transaction.on_commit(partial(_enqueue, claim))
        pending = True
    return pending
