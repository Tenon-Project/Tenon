from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
import uuid

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.container_image.models import ContainerImage, ContainerImageArtifact, ContainerImageImportTask
from src.apps.container_image.utils.public_registry import PublicRegistryClient, RegistryImportError, parse_image_reference
from src.apps.container_image.utils.hub_proxy import HUB_REGISTRY, default_hub_account, hub_proxy_route, registry_account_matches
from src.apps.container_image.utils.registry_storage import (
    digest_for_bytes,
    manifest_json,
    manifest_platforms,
    normalize_architecture_from_manifest,
    repository_manifest_revision_link,
    registry_blob_object,
    store_blob_link,
    store_manifest,
)
from src.util.logger import Log
from src.util.s3Utils import file_exists_in_s3, get_s3_object_info


DEFAULT_IMPORT_COPY_WORKERS = 3
PUBLIC_REGISTRY_CLIENT_TYPE = PublicRegistryClient


def _registry_error(message: str, msg_key: str, **msg_params):
    """构造携带国际化消息键的仓库导入异常。

    Args:
        message: 错误详情消息。
        msg_key: 国际化消息键。
        **msg_params: 国际化模板参数。

    Returns:
        ``RegistryImportError`` 实例。
    """
    return RegistryImportError(message, msg_key, msg_params)


def _image_object_prefix(image_id: str) -> str:
    """生成容器镜像在对象存储中的根前缀。

    Args:
        image_id: 容器镜像 ID。

    Returns:
        对象存储前缀路径。
    """
    return f"container-images/{image_id}/"


def _set_task_progress(task: ContainerImageImportTask, **kwargs):
    """合并并持久化导入任务进度字段。

    Args:
        task: 目标导入任务实例。
        **kwargs: 要写入 ``progress`` JSON 的键值对。
    """
    progress = task.progress or {}
    progress.update(kwargs)
    task.progress = progress
    task.save(update_fields=["progress"])


def _collect_referenced_blobs(manifest_data: dict) -> list[dict]:
    """提取 Manifest 引用的 config、layer 及子 Manifest 描述项。

    Args:
        manifest_data: 解析后的 Manifest 字典。

    Returns:
        引用对象描述字典列表。
    """
    blobs = []
    config = manifest_data.get("config")
    if isinstance(config, dict) and config.get("digest"):
        blobs.append({
            "type": "config",
            "digest": config.get("digest"),
            "size": config.get("size") or 0,
            "media_type": config.get("mediaType") or "",
        })
    for layer in manifest_data.get("layers") or []:
        if isinstance(layer, dict) and layer.get("digest"):
            blobs.append({
                "type": "layer",
                "digest": layer.get("digest"),
                "size": layer.get("size") or 0,
                "media_type": layer.get("mediaType") or "",
            })
    for manifest in manifest_data.get("manifests") or []:
        if isinstance(manifest, dict) and manifest.get("digest"):
            blobs.append({
                "type": "manifest",
                "digest": manifest.get("digest"),
                "size": manifest.get("size") or 0,
                "media_type": manifest.get("mediaType") or "",
            })
    return blobs


def _build_import_plan(client: PublicRegistryClient, manifest_bytes: bytes) -> list[dict]:
    """递归展开 Manifest 树并生成去重后的导入计划。

    Args:
        client: 公网镜像仓库客户端。
        manifest_bytes: 根 Manifest 原始字节内容。

    Returns:
        按需导入的 Blob 与子 Manifest 条目列表。

    Raises:
        RegistryImportError: Manifest 解析失败或子 Manifest 摘要校验失败。
    """
    manifest_data = manifest_json(manifest_bytes)
    if not manifest_data:
        raise _registry_error("Manifest解析失败", "api.containerImage.manifestParseFailed")

    plan = []
    seen_manifests = set()
    seen_blobs = set()

    def add_manifest_tree(current_manifest_bytes: bytes):
        """递归遍历单个 Manifest 并将其引用项加入导入计划。

        Args:
            current_manifest_bytes: 当前待展开的 Manifest 字节内容。

        Raises:
            RegistryImportError: Manifest 解析失败或子 Manifest 摘要不匹配。
        """
        current_manifest_data = manifest_json(current_manifest_bytes)
        if not current_manifest_data:
            raise _registry_error("Manifest解析失败", "api.containerImage.manifestParseFailed")

        for blob in _collect_referenced_blobs(current_manifest_data):
            digest = blob["digest"]
            if not digest:
                continue
            if blob["type"] == "manifest":
                if digest in seen_manifests:
                    continue
                child_bytes, child_media_type, remote_digest = client.get_manifest(digest)
                child_digest = digest_for_bytes(child_bytes)
                if remote_digest and remote_digest != child_digest:
                    raise _registry_error(
                        f"子Manifest摘要校验失败: {digest}",
                        "api.containerImage.childManifestDigestCheckFailed",
                        digest=digest,
                    )
                if child_digest != digest:
                    raise _registry_error(
                        f"子Manifest摘要不匹配: {digest}",
                        "api.containerImage.childManifestDigestMismatch",
                        digest=digest,
                    )
                seen_manifests.add(digest)
                plan.append({
                    **blob,
                    "media_type": child_media_type or blob["media_type"],
                    "size": int(blob.get("size") or len(child_bytes)),
                    "manifest_bytes": child_bytes,
                })
                add_manifest_tree(child_bytes)
                continue

            if digest in seen_blobs:
                continue
            seen_blobs.add(digest)
            plan.append(blob)

    add_manifest_tree(manifest_bytes)
    return plan


def _copy_import_plan_item(client: PublicRegistryClient, repository: str, item: dict) -> tuple[dict, int]:
    """将单个导入计划条目写入对象存储与仓库索引。

    Args:
        client: 公网镜像仓库客户端。
        repository: 目标仓库名。
        item: 导入计划条目字典。

    Returns:
        ``(copied_item_dict, item_size)`` 二元组。

    Raises:
        RegistryImportError: 子 Manifest 摘要不匹配或 Blob 索引写入失败。
    """
    digest = item["digest"]
    if item["type"] == "manifest":
        manifest_bytes = item["manifest_bytes"]
        stored_digest, stored_size = store_manifest(
            repository,
            digest.replace(":", "-"),
            manifest_bytes,
            item.get("media_type") or "",
        )
        if stored_digest != digest:
            raise _registry_error(
                f"子Manifest摘要不匹配: {digest}",
                "api.containerImage.childManifestDigestMismatch",
                digest=digest,
            )
        manifest_size = int(item.get("size") or stored_size)
        return {
            "type": "manifest",
            "digest": digest,
            "size": manifest_size,
            "media_type": item.get("media_type") or "",
        }, manifest_size

    object_name, copied_size = client.copy_blob_to_s3(digest)
    if not store_blob_link(repository, digest):
        raise _registry_error(
            f"Blob索引写入失败: {digest}",
            "api.containerImage.blobIndexWriteFailed",
            digest=digest,
        )
    declared_size = int(item.get("size") or 0)
    if declared_size <= 0 and copied_size < 0:
        info = get_s3_object_info(object_name)
        declared_size = info.size if info else 0
    blob_size = declared_size if declared_size > 0 else max(copied_size, 0)
    return {**item, "object_name": object_name, "size": blob_size}, blob_size


def _import_copy_workers(total_items: int) -> int:
    """解析 blob 并发拷贝数；配置缺失或非法时回退默认值。

    Args:
        total_items: 待拷贝条目总数。

    Returns:
        限制在 ``[1, total_items]`` 范围内的并发线程数。
    """
    configured = getattr(settings, "CONTAINER_IMAGE_IMPORT_COPY_WORKERS", None)
    try:
        workers = int(configured)
    except (TypeError, ValueError):
        workers = DEFAULT_IMPORT_COPY_WORKERS
    return max(1, min(workers, total_items))


def _copy_client_for_worker(client: PublicRegistryClient):
    """为并发导入线程克隆独立会话的仓库客户端。

    Args:
        client: 原始公网镜像仓库客户端。

    Returns:
        克隆后的客户端实例或原测试替身对象。
    """
    if isinstance(client, PUBLIC_REGISTRY_CLIENT_TYPE):
        return client.clone()
    return client


def _copy_import_plan(client: PublicRegistryClient, repository: str, plan: list[dict], progress_callback=None) -> tuple[list[dict], int]:
    """按并发上限执行导入计划中的全部条目拷贝。

    Args:
        client: 公网镜像仓库客户端。
        repository: 目标仓库名。
        plan: 待执行的导入计划列表。
        progress_callback: 可选进度回调函数，接收 ``(completed, total, item)``。

    Returns:
        ``(copied_blobs, total_size)`` 二元组。
    """
    copied_blobs = []
    total_size = 0
    total_items = len(plan)
    if total_items <= 0:
        return copied_blobs, total_size

    workers = _import_copy_workers(total_items)
    if workers == 1:
        for index, item in enumerate(plan, start=1):
            copied_blob, copied_size = _copy_import_plan_item(client, repository, item)
            copied_blobs.append(copied_blob)
            total_size += copied_size
            if progress_callback:
                progress_callback(index, total_items, copied_blob)
        return copied_blobs, total_size

    completed = 0
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="container-image-import") as executor:
        futures = [
            executor.submit(_copy_import_plan_item, _copy_client_for_worker(client), repository, item)
            for item in plan
        ]
        try:
            for future in as_completed(futures):
                copied_blob, copied_size = future.result()
                copied_blobs.append(copied_blob)
                total_size += copied_size
                completed += 1
                if progress_callback:
                    progress_callback(completed, total_items, copied_blob)
        except Exception:
            for future in futures:
                future.cancel()
            raise
    return copied_blobs, total_size


def _import_manifest_tree(client: PublicRegistryClient, repository: str, manifest_bytes: bytes, media_type: str) -> tuple[list[dict], int]:
    """构建导入计划并拷贝整个 Manifest 树关联的对象。

    Args:
        client: 公网镜像仓库客户端。
        repository: 目标仓库名。
        manifest_bytes: 根 Manifest 字节内容。
        media_type: 根 Manifest 媒体类型。

    Returns:
        ``(copied_blobs, total_size)`` 二元组。
    """
    plan = _build_import_plan(client, manifest_bytes)
    return _copy_import_plan(client, repository, plan)


def _upsert_artifact(image: ContainerImage, artifact_type: str, digest: str, media_type: str, size: int):
    """新增或更新镜像关联的制品元数据记录。

    Args:
        image: 目标容器镜像实例。
        artifact_type: 制品类型。
        digest: 制品摘要。
        media_type: 制品媒体类型。
        size: 制品字节大小。
    """
    file_name = digest.replace(":", "_")
    object_name = registry_blob_object(digest)
    ContainerImageArtifact.objects.update_or_create(
        image=image,
        file_name=file_name,
        defaults={
            "artifact_type": artifact_type if artifact_type in {"manifest", "config", "layer"} else "other",
            "object_name": object_name,
            "digest": digest,
            "media_type": media_type or "",
            "size": size or 0,
            "uploaded": file_exists_in_s3(object_name),
        },
    )


def import_public_image(task_id: str):
    """执行公网镜像拉取导入任务并持久化镜像及制品元数据。

    Args:
        task_id: ``ContainerImageImportTask`` 主键 ID。
    """
    task = ContainerImageImportTask.objects.filter(id=task_id).first()
    if not task:
        return

    task.status = "running"
    task.started_at = timezone.now()
    task.error_message = ""
    task.progress = {"stage": "parseReference", "stageKey": "containerImages.importStage.parseReference", "current": 0, "total": 0}
    task.save(update_fields=["status", "started_at", "error_message", "progress"])

    try:
        hub_account = default_hub_account()
        selected_account = task.registry_account
        parsed = parse_image_reference(task.source_reference, hub_proxy=bool(hub_account and hub_account.proxy_url))
        if not selected_account and parsed["registry"] == HUB_REGISTRY and hub_account and (hub_account.proxy_url or hub_account.auth_enabled):
            selected_account = hub_account
        if selected_account and not registry_account_matches(parsed["registry"], selected_account):
            raise RegistryImportError("镜像源与仓库账户不匹配，拒绝转发凭证")
        route = hub_proxy_route(selected_account)
        # 从关联的仓库账户获取认证信息
        username, password = "", ""
        if selected_account and selected_account.auth_enabled:
            from src.apps.container_image.utils.crypto import decrypt_registry_password
            username = selected_account.username
            password = decrypt_registry_password(selected_account.encrypted_password)
        client = PublicRegistryClient(parsed["registry"], parsed["repository"], username=username, password=password,
                                      **({"proxy_route": route} if route else {}))
        manifest_bytes, media_type, remote_digest = client.get_manifest(parsed["reference"])
        manifest_digest = digest_for_bytes(manifest_bytes)
        if remote_digest and remote_digest != manifest_digest:
            raise _registry_error("Manifest摘要校验失败", "api.containerImage.manifestDigestCheckFailed")

        manifest_data = manifest_json(manifest_bytes)
        if not manifest_data:
            raise _registry_error("Manifest解析失败", "api.containerImage.manifestParseFailed")

        import_plan = _build_import_plan(client, manifest_bytes)
        total_items = len(import_plan)
        _set_task_progress(
            task,
            stage="pullBlob",
            stageKey="containerImages.importStage.pullBlob",
            current=0,
            total=total_items,
            manifest_digest=manifest_digest,
        )

        def update_pull_progress(current: int, total: int, copied_blob: dict):
            """在拷贝 Blob 过程中刷新任务拉取进度。

            Args:
                current: 已完成条目数。
                total: 导入计划总条目数。
                copied_blob: 当前完成拷贝的条目描述字典。
            """
            _set_task_progress(
                task,
                stage="pullBlob",
                stageKey="containerImages.importStage.pullBlob",
                current=current,
                total=total,
                manifest_digest=manifest_digest,
                current_digest=copied_blob.get("digest") or "",
                current_type=copied_blob.get("type") or "",
            )

        copied_blobs, total_size = _copy_import_plan(
            client,
            task.target_repository,
            import_plan,
            progress_callback=update_pull_progress,
        )

        _set_task_progress(
            task,
            stage="writeManifest",
            stageKey="containerImages.importStage.writeManifest",
            current=total_items,
            total=total_items,
        )
        stored_digest, manifest_size = store_manifest(task.target_repository, task.target_tag, manifest_bytes, media_type)
        total_size += manifest_size

        architecture = task.architecture
        if architecture == "multi":
            architecture = normalize_architecture_from_manifest(manifest_data, "multi")

        with transaction.atomic():
            image = ContainerImage.objects.filter(
                repository=task.target_repository,
                tag=task.target_tag,
                architecture=architecture,
            ).first()
            if not image:
                image_id = uuid.uuid4()
                image = ContainerImage.objects.create(
                    id=image_id,
                    name=task.target_repository.split("/")[-1],
                    repository=task.target_repository,
                    tag=task.target_tag,
                    architecture=architecture,
                    object_prefix=_image_object_prefix(str(image_id)),
                    creator=task.creator,
                )
            image.name = task.target_repository.split("/")[-1]
            image.digest = stored_digest
            image.media_type = media_type
            image.source_type = "public_pull"
            image.source_reference = task.source_reference
            image.registry_path = registry_blob_object(stored_digest)
            image.platforms = manifest_platforms(manifest_data)
            image.description = ""
            image.status = "ready"
            image.total_size = total_size
            image.manifest_object = repository_manifest_revision_link(task.target_repository, stored_digest)
            image.config_object = ""
            image.save()

            _upsert_artifact(image, "manifest", stored_digest, media_type, manifest_size)
            config_digest = ""
            for blob in copied_blobs:
                _upsert_artifact(image, blob["type"], blob["digest"], blob["media_type"], blob["size"])
                if blob["type"] == "config":
                    config_digest = blob["digest"]
            if config_digest:
                image.config_object = registry_blob_object(config_digest)
                image.save(update_fields=["config_object", "updated_at"])

            task.image = image
            task.status = "success"
            task.finished_at = timezone.now()
            task.progress = {
                "stage": "completed",
                "stageKey": "containerImages.importStage.completed",
                "current": total_items,
                "total": total_items,
                "manifest_digest": stored_digest,
            }
            task.save(update_fields=["image", "status", "finished_at", "progress"])
    except (RegistryImportError, IntegrityError, Exception) as e:
        Log.error(f"公网镜像拉取失败: {e}")
        task.status = "failed"
        task.error_message = str(e)
        is_registry_error = isinstance(e, RegistryImportError)
        task.finished_at = timezone.now()
        task.progress = {
            **(task.progress or {}),
            "stage": "failed",
            "stageKey": "containerImages.importStage.failed",
            "errorKey": e.msg_key if is_registry_error else "api.containerImage.importFailed",
            "errorParams": e.msg_params if is_registry_error else {"detail": str(e)},
        }
        task.save(update_fields=["status", "error_message", "finished_at", "progress"])


def start_import_task(task: ContainerImageImportTask):
    """在后台守护线程中启动公网镜像拉取任务。

    Args:
        task: 待执行的导入任务实例。
    """
    thread = threading.Thread(target=import_public_image, args=(str(task.id),), daemon=True)
    thread.start()
