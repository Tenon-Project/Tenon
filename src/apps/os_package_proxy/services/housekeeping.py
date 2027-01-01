"""Bounded recovery of staging objects only; never removes ready packages or retained release data."""
from datetime import timedelta
from itertools import islice
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from src.apps.workers.task_queue import task_handler,TaskQueue
from src.util.s3Utils import get_s3_bucket,get_s3_client
from ..models import ApkTransferReservation, HostedPackageUpload, OsDownloadAttempt, OsArtifact, RepoMirror
from . import storage

@task_handler("os_package_proxy.maintenance")
def sweep(payload):
    if payload:raise ValueError("巡检任务不可携带目标路径")
    from .transit import clean_expired
    clean_expired()
    now=timezone.now();cut=now-timedelta(minutes=15)
    ApkTransferReservation.objects.filter(expires_at__lte=now).delete()
    ids=OsDownloadAttempt.objects.filter(Q(status="fetching",heartbeat_at__lt=cut)|Q(status="sweeping")).order_by("heartbeat_at","pk").values_list("pk",flat=True)[:24]
    for uid in list(ids):
        with transaction.atomic():
            art_id=OsDownloadAttempt.objects.filter(pk=uid).values_list("artifact_id",flat=True).first()
            if not art_id:continue
            art=OsArtifact.objects.select_for_update().get(pk=art_id)
            attempt=OsDownloadAttempt.objects.select_for_update().get(pk=uid)
            if attempt.status=="fetching" and attempt.heartbeat_at<cut:
                if art.status=="fetching" and art.download_generation==attempt.generation:
                    art.status="missing";art.available_bytes=0;art.save(update_fields=["status","available_bytes"])
                attempt.status="sweeping";attempt.finished_at=now;attempt.save(update_fields=["status","finished_at"])
            if attempt.status!="sweeping":continue
        # Prefix is derived exclusively from two typed receipt fields. It cannot
        # address a ready object, another generation or another S3 namespace.
        prefix=f"{storage.PREFIX}.parts/{art_id}/{attempt.generation}/"
        client=get_s3_client();bucket=get_s3_bucket()
        parts=list(islice(client.list_objects(bucket,prefix=prefix,recursive=True),65))
        for item in parts[:64]:
            part=item.object_name.removeprefix(prefix)
            if item.object_name.startswith(prefix) and part.isascii() and part.isdigit():
                client.remove_object(bucket,item.object_name)
        if len(parts)<65:OsDownloadAttempt.objects.filter(pk=uid,status="sweeping").update(status="recovered")
    old=now-timedelta(hours=24)
    ids=HostedPackageUpload.objects.filter(Q(status="pending",created_at__lt=old)|Q(status="expiring")).order_by("created_at").values_list("pk",flat=True)[:8]
    for uid in list(ids):
        with transaction.atomic():
            u=HostedPackageUpload.objects.select_for_update().get(pk=uid)
            if u.status=="pending" and u.created_at<old:
                u.status="expiring";u.save(update_fields=["status"])
            if u.status!="expiring":continue
            parts=list(u.parts.order_by("position")[:65])
        for p in parts[:64]:
            if u.object_key!=f"{storage.PREFIX}.hosted-upload/{u.pk}/" or p.object_key!=u.object_key+str(p.position)+"-"+p.sha256:
                raise ValueError("上传暂存前缀与记录不符")
            get_s3_client().remove_object(get_s3_bucket(),p.object_key)
            u.parts.filter(pk=p.pk).delete()
        if len(parts)<65:HostedPackageUpload.objects.filter(pk=uid,status="expiring").update(status="expired")
    # Disabled groups and hosted repositories never trigger public traffic.
    due=RepoMirror.objects.filter(enabled=True,repository__repo_mode="proxy",repository__memberships__enabled=True,
        repository__memberships__group__enabled=True).filter(Q(health_checked_at__lt=now-timedelta(minutes=10))|Q(health_checked_at=None)).order_by("health_checked_at","pk").values_list("pk",flat=True).distinct()[:4]
    for mid in due:
        TaskQueue.enqueue("package_index","os_package_proxy.probe",{"mirror":str(mid)},coalesce_key="osrepo:probe:"+str(mid))
    return {"status":"swept"}

@task_handler("os_package_proxy.probe")
def probe(payload):
    from uuid import UUID
    from . import health,snapshots
    from .apk_metadata import index_names
    from ..tasks import _route
    if set(payload)!={"mirror"}:raise ValueError("镜像探测参数错误")
    m=RepoMirror.objects.select_related("repository").get(pk=UUID(payload["mirror"]),enabled=True)
    if not m.repository.memberships.filter(enabled=True,group__enabled=True).exists():return {"status":"disabled"}
    repo=m.repository
    if repo.repo_mode!="proxy":raise ValueError("不可探测托管仓库")
    first=next(iter(sorted(snapshots.partitions(repo))),None)
    if first is None:return {"status":"no_partitions"}
    leaf="InRelease" if repo.format=="apt" else "repomd.xml" if repo.format=="yum" else index_names(repo)[0]
    return {"healthy":health.probe(m,_route(repo,"/".join(filter(None,(first,leaf)))))}
