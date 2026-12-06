from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import uuid
from pathlib import Path

from django.conf import settings
from django.db import IntegrityError, transaction

from src.apps.container_image.models import ContainerImageBuildContext, ContainerImageBuildContextVersion
from src.util.logger import Log
from src.util.s3Utils import (
    absolute_url,
    get_s3_object_info,
    get_presigned_put_url,
    get_presigned_url,
    upload_file_to_s3,
)


BUILD_CONTEXT_ROOT = "container-image-build-contexts"
BUILD_CONTEXT_UPLOAD_EXPIRES = 6 * 60 * 60
BUILD_CONTEXT_ARCHIVE_EXPIRES = 6 * 60 * 60
MAX_DOCKERFILE_BYTES = 512 * 1024
MAX_TEXT_FILE_BYTES = 1024 * 1024
MAX_EDITOR_COMMIT_BYTES = 5 * 1024 * 1024
MAX_TEXT_CACHE_FILE_BYTES = 256 * 1024
MAX_TEXT_CACHE_TOTAL_BYTES = 1024 * 1024
MAX_REPO_FILES = 5000
MAX_REPO_BYTES = 1024 * 1024 * 1024


class BuildContextError(Exception):
    pass


def _repo_root() -> Path:
    root = Path(settings.BASE_DIR) / "data" / "container-image-build-contexts" / "repos"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _run_git(args: list[str], *, cwd: Path | None = None, input_text: str | None = None, timeout: int = 60) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        input=input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise BuildContextError((result.stderr or result.stdout or "git command failed").strip())
    return result.stdout.strip()


def normalize_build_context_name(name: str) -> str:
    value = str(name or "").strip()
    if not value or len(value) > 128:
        raise BuildContextError("Build Context 名称不能为空或超过128字符")
    return value


def normalize_branch(branch: str | None) -> str:
    value = str(branch or "main").strip() or "main"
    if len(value) > 128 or value.startswith("-") or ".." in value or value.endswith(".lock"):
        raise BuildContextError("分支名称不合法")
    if any(ch in value for ch in " ~^:?*[\\"):
        raise BuildContextError("分支名称包含非法字符")
    return value


def normalize_version(version: str | None) -> str:
    value = str(version or "").strip()
    if not value:
        value = f"v-{uuid.uuid4().hex[:12]}"
    if len(value) > 128 or any(ch in value for ch in "\x00/\\"):
        raise BuildContextError("版本号不合法")
    return value


def normalize_repo_path(path: str) -> str:
    raw = str(path or "").strip().replace("\\", "/")
    if not raw or raw.startswith("/") or "\x00" in raw:
        raise BuildContextError("文件路径不合法")
    parts = [part for part in raw.split("/") if part]
    if not parts or any(part in {".", ".."} for part in parts):
        raise BuildContextError("文件路径不能包含 . 或 ..")
    return "/".join(parts)


def ensure_git_repo(context: ContainerImageBuildContext) -> Path:
    if not context.repo_path:
        context.repo_path = str(_repo_root() / f"{context.id}.git")
        context.save(update_fields=["repo_path", "updated_at"])
    repo = Path(context.repo_path)
    if not repo.exists():
        repo.parent.mkdir(parents=True, exist_ok=True)
        _run_git(["init", "--bare", str(repo)], timeout=30)
    return repo


def create_context(*, name: str, description: str = "", default_branch: str = "main", default_dockerfile: str = "Dockerfile", creator=None) -> ContainerImageBuildContext:
    name = normalize_build_context_name(name)
    branch = normalize_branch(default_branch)
    dockerfile = normalize_repo_path(default_dockerfile)
    try:
        with transaction.atomic():
            context = ContainerImageBuildContext.objects.create(
                name=name,
                description=str(description or "")[:4000],
                default_branch=branch,
                default_dockerfile=dockerfile,
                creator=creator,
            )
            context.repo_path = str(_repo_root() / f"{context.id}.git")
            context.save(update_fields=["repo_path", "updated_at"])
        return context
    except IntegrityError as exc:
        raise BuildContextError("同名 Build Context 已存在") from exc


def update_context(context: ContainerImageBuildContext, *, name: str | None = None, description: str | None = None, default_branch: str | None = None, default_dockerfile: str | None = None) -> ContainerImageBuildContext:
    if name is not None:
        context.name = normalize_build_context_name(name)
    if description is not None:
        context.description = str(description or "")[:4000]
    if default_branch is not None:
        context.default_branch = normalize_branch(default_branch)
    if default_dockerfile is not None:
        context.default_dockerfile = normalize_repo_path(default_dockerfile)
    try:
        context.save(update_fields=["name", "description", "default_branch", "default_dockerfile", "updated_at"])
    except IntegrityError as exc:
        raise BuildContextError("同名 Build Context 已存在") from exc
    return context


def delete_context(context: ContainerImageBuildContext) -> None:
    repo_path = Path(context.repo_path) if context.repo_path else None
    with transaction.atomic():
        context.delete()
        if repo_path:
            transaction.on_commit(lambda repo_path=repo_path: shutil.rmtree(repo_path, ignore_errors=True))


def _context_to_dict(context: ContainerImageBuildContext) -> dict:
    latest = context.latest_version
    return {
        "id": str(context.id),
        "name": context.name,
        "description": context.description,
        "default_branch": context.default_branch,
        "default_dockerfile": context.default_dockerfile,
        "source_type": context.source_type,
        "repo_path": context.repo_path,
        "head_commit": context.head_commit,
        "latest_version_id": str(latest.id) if latest else None,
        "latest_version": _version_to_dict(latest) if latest else None,
        "creator": {
            "id": context.creator.id,
            "user_name": context.creator.userName,
        } if context.creator else None,
        "created_at": context.created_at,
        "updated_at": context.updated_at,
    }


def _version_to_dict(version: ContainerImageBuildContextVersion | None, *, include_url: bool = False) -> dict | None:
    if not version:
        return None
    data = {
        "id": str(version.id),
        "context_id": str(version.context_id),
        "version": version.version,
        "source_type": version.source_type,
        "status": version.status,
        "source_object_name": version.source_object_name,
        "object_name": version.object_name,
        "content_sha256": version.content_sha256,
        "size": version.size,
        "branch": version.branch,
        "commit_sha": version.commit_sha,
        "commit_message": version.commit_message,
        "dockerfile": version.dockerfile,
        "dockerfile_content": version.dockerfile_content,
        "manifest": version.manifest or {},
        "error_message": version.error_message,
        "creator": {
            "id": version.creator.id,
            "user_name": version.creator.userName,
        } if version.creator else None,
        "created_at": version.created_at,
        "updated_at": version.updated_at,
    }
    if include_url and version.object_name and version.status == "ready":
        data["context_url"] = get_presigned_url(version.object_name, expires=BUILD_CONTEXT_ARCHIVE_EXPIRES)
    return data


def context_to_dict(context: ContainerImageBuildContext) -> dict:
    return _context_to_dict(context)


def version_to_dict(version: ContainerImageBuildContextVersion, *, include_url: bool = False) -> dict:
    return _version_to_dict(version, include_url=include_url) or {}


def prepare_directory_upload(
    context: ContainerImageBuildContext,
    *,
    version: str,
    branch: str | None = None,
    dockerfile: str | None = None,
    commit_message: str = "",
    creator=None,
) -> dict:
    version_name = normalize_version(version)
    branch_name = normalize_branch(branch or context.default_branch)
    dockerfile_path = normalize_repo_path(dockerfile or context.default_dockerfile)
    source_object = f"{BUILD_CONTEXT_ROOT}/{context.id}/uploads/{version_name}-{uuid.uuid4().hex}.tar"
    try:
        with transaction.atomic():
            item = ContainerImageBuildContextVersion.objects.create(
                context=context,
                version=version_name,
                source_type="directory",
                status="pending",
                source_object_name=source_object,
                branch=branch_name,
                dockerfile=dockerfile_path,
                commit_message=(commit_message or f"Upload {version_name}")[:255],
                creator=creator,
            )
    except IntegrityError as exc:
        raise BuildContextError("同名版本已存在") from exc
    upload_url = get_presigned_put_url(source_object, expires=BUILD_CONTEXT_UPLOAD_EXPIRES)
    if not upload_url:
        raise BuildContextError("生成上传地址失败")
    return {
        "version": version_to_dict(item),
        "upload_url": upload_url,
        "object_name": source_object,
        "expires": BUILD_CONTEXT_UPLOAD_EXPIRES,
    }


def create_editor_version(
    context: ContainerImageBuildContext,
    *,
    version: str,
    branch: str | None,
    dockerfile: str,
    dockerfile_content: str,
    commit_message: str = "",
    creator=None,
) -> ContainerImageBuildContextVersion:
    content = str(dockerfile_content or "")
    if len(content.encode("utf-8")) > MAX_DOCKERFILE_BYTES:
        raise BuildContextError("Dockerfile 内容过大")
    dockerfile_path = normalize_repo_path(dockerfile or context.default_dockerfile)
    try:
        item = ContainerImageBuildContextVersion.objects.create(
            context=context,
            version=normalize_version(version),
            source_type="editor",
            status="pending",
            branch=normalize_branch(branch or context.default_branch),
            dockerfile=dockerfile_path,
            dockerfile_content=content,
            commit_message=(commit_message or f"Edit {dockerfile_path}")[:255],
            creator=creator,
        )
    except IntegrityError as exc:
        raise BuildContextError("同名版本已存在") from exc
    enqueue_context_version_task(item)
    return item


def create_file_version(
    context: ContainerImageBuildContext,
    *,
    version: str,
    branch: str | None,
    dockerfile: str,
    files: list[dict] | None = None,
    deletions: list[str] | None = None,
    commit_message: str = "",
    creator=None,
) -> ContainerImageBuildContextVersion:
    dockerfile_path = normalize_repo_path(dockerfile or context.default_dockerfile)
    normalized_files: list[dict] = []
    total = 0
    for item in files or []:
        path = normalize_repo_path(item.get("path"))
        if path.startswith(".git/") or path == ".git":
            raise BuildContextError("不能修改 .git 目录")
        content = str(item.get("content") or "")
        size = len(content.encode("utf-8"))
        if size > MAX_TEXT_FILE_BYTES:
            raise BuildContextError("单个文本文件过大")
        total += size
        if total > MAX_EDITOR_COMMIT_BYTES:
            raise BuildContextError("提交内容过大")
        normalized_files.append({"path": path, "content": content})
    normalized_deletions = [normalize_repo_path(path) for path in deletions or []]
    if not normalized_files and not normalized_deletions:
        raise BuildContextError("没有可提交的文件变更")
    try:
        item = ContainerImageBuildContextVersion.objects.create(
            context=context,
            version=normalize_version(version),
            source_type="editor",
            status="pending",
            branch=normalize_branch(branch or context.default_branch),
            dockerfile=dockerfile_path,
            dockerfile_content="",
            commit_message=(commit_message or "Edit build context files")[:255],
            manifest={"pending_files": [{"path": file["path"], "size": len(file["content"].encode("utf-8"))} for file in normalized_files], "pending_deletions": normalized_deletions},
            creator=creator,
        )
    except IntegrityError as exc:
        raise BuildContextError("同名版本已存在") from exc
    item.manifest = {
        **(item.manifest or {}),
        "_editor_files": normalized_files,
    }
    item.save(update_fields=["manifest", "updated_at"])
    enqueue_context_version_task(item)
    return item


def commit_directory_upload(version_obj: ContainerImageBuildContextVersion) -> ContainerImageBuildContextVersion:
    if version_obj.status != "pending" or not version_obj.source_object_name:
        raise BuildContextError("版本状态不允许提交上传")
    info = get_s3_object_info(version_obj.source_object_name)
    if not info:
        raise BuildContextError("上传归档不存在")
    version_obj.size = int(info.size or 0)
    version_obj.save(update_fields=["size", "updated_at"])
    enqueue_context_version_task(version_obj)
    return version_obj


def enqueue_context_version_task(version_obj: ContainerImageBuildContextVersion, *, idempotency_key: str | None = None) -> bool:
    try:
        from src.apps.workers.task_queue import TaskQueue
        TaskQueue.enqueue(
            "default",
            "container_image.build_context.version",
            {"version_id": str(version_obj.id)},
            idempotency_key=idempotency_key or f"container-image-build-context-version:{version_obj.id}",
        )
        return True
    except Exception as exc:
        version_obj.status = "failed"
        version_obj.error_message = str(exc)[:4000]
        version_obj.save(update_fields=["status", "error_message", "updated_at"])
        return False


def _safe_extract_tar(archive: tarfile.TarFile, dest: Path) -> list[dict]:
    manifest: list[dict] = []
    total = 0
    for member in archive.getmembers():
        if not member.isfile():
            continue
        path = normalize_repo_path(member.name)
        if path.startswith(".git/") or path == ".git":
            continue
        total += int(member.size or 0)
        if len(manifest) >= MAX_REPO_FILES or total > MAX_REPO_BYTES:
            raise BuildContextError("Build Context 文件数量或大小超出限制")
        target = dest / path
        target.parent.mkdir(parents=True, exist_ok=True)
        source = archive.extractfile(member)
        if source is None:
            continue
        with target.open("wb") as out:
            shutil.copyfileobj(source, out)
        manifest.append({"path": path, "size": int(member.size or 0)})
    if not manifest:
        raise BuildContextError("Build Context 归档为空")
    return manifest


def _clear_worktree_content(worktree: Path) -> None:
    for item in worktree.iterdir():
        if item.name == ".git":
            continue
        if item.is_dir():
            shutil.rmtree(item)
        else:
            item.unlink(missing_ok=True)


def _copy_repo_to_worktree(repo: Path, branch: str, worktree: Path) -> None:
    if any(repo.iterdir()):
        try:
            _run_git(["clone", str(repo), str(worktree)], timeout=120)
            try:
                _run_git(["checkout", branch], cwd=worktree, timeout=30)
            except BuildContextError:
                _run_git(["checkout", "-B", branch], cwd=worktree, timeout=30)
            return
        except BuildContextError:
            pass
    worktree.mkdir(parents=True, exist_ok=True)
    _run_git(["init"], cwd=worktree, timeout=30)
    _run_git(["remote", "add", "origin", str(repo)], cwd=worktree, timeout=30)
    _run_git(["checkout", "-B", branch], cwd=worktree, timeout=30)


def _export_repo_ref(repo: Path, ref: str, worktree: Path) -> bool:
    ref_value = str(ref or "").strip()
    if not ref_value:
        return False
    try:
        _run_git(["clone", str(repo), str(worktree)], timeout=120)
        _run_git(["checkout", ref_value], cwd=worktree, timeout=30)
        return True
    except BuildContextError:
        shutil.rmtree(worktree, ignore_errors=True)
        return False


def _commit_worktree(worktree: Path, branch: str, message: str) -> str:
    _run_git(["config", "user.email", "container-image@tenon.local"], cwd=worktree)
    _run_git(["config", "user.name", "Tenon Container Image"], cwd=worktree)
    _run_git(["add", "-A"], cwd=worktree, timeout=120)
    status = _run_git(["status", "--porcelain"], cwd=worktree)
    if status:
        _run_git(["commit", "-m", message or "Update build context"], cwd=worktree, timeout=120)
    commit_sha = _run_git(["rev-parse", "HEAD"], cwd=worktree)
    _run_git(["push", "-u", "origin", f"HEAD:{branch}"], cwd=worktree, timeout=120)
    return commit_sha


def _archive_worktree(worktree: Path, object_name: str) -> tuple[int, str]:
    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        with tarfile.open(tmp_path, "w") as archive:
            for root, dirs, files in os.walk(worktree):
                dirs[:] = [item for item in dirs if item != ".git"]
                for name in files:
                    path = Path(root) / name
                    rel = path.relative_to(worktree)
                    archive.add(path, arcname=str(rel))
        size = tmp_path.stat().st_size
        digest = hashlib.sha256(tmp_path.read_bytes()).hexdigest()
        if not upload_file_to_s3(str(tmp_path), object_name, content_type="application/x-tar"):
            raise BuildContextError("上传 Build Context 归档失败")
        return size, digest
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception as exc:
            Log.warning(f"清理临时 Build Context 归档失败 path={tmp_path}: {exc}")


def _read_dockerfile(worktree: Path, dockerfile: str) -> str:
    try:
        data = (worktree / dockerfile).read_bytes()
    except FileNotFoundError:
        return ""
    if len(data) > MAX_DOCKERFILE_BYTES:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def _collect_text_cache(worktree: Path, manifest: list[dict]) -> dict:
    cache: dict[str, str] = {}
    total = 0
    for item in manifest:
        path = str(item.get("path") or "")
        if not path:
            continue
        try:
            safe_path = normalize_repo_path(path)
        except BuildContextError:
            continue
        target = worktree / safe_path
        try:
            size = target.stat().st_size
        except FileNotFoundError:
            continue
        if size > MAX_TEXT_CACHE_FILE_BYTES or total + size > MAX_TEXT_CACHE_TOTAL_BYTES:
            continue
        try:
            content = target.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        cache[safe_path] = content
        total += size
    return cache


def materialize_context_version(version_id: str) -> dict:
    version_obj = ContainerImageBuildContextVersion.objects.select_related("context").filter(id=version_id).first()
    if not version_obj:
        return {"success": False, "error": "version not found"}
    context = version_obj.context
    repo = ensure_git_repo(context)
    work_parent = Path(tempfile.mkdtemp(prefix="sm-build-context-"))
    worktree = work_parent / "worktree"
    try:
        _copy_repo_to_worktree(repo, version_obj.branch, worktree)
        if version_obj.source_type == "directory":
            response = None
            try:
                from src.util.s3Utils import get_s3_client, get_s3_bucket
                response = get_s3_client().get_object(get_s3_bucket(), version_obj.source_object_name)
                payload = response.read()
                _clear_worktree_content(worktree)
                with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as archive:
                    manifest = _safe_extract_tar(archive, worktree)
            finally:
                if response:
                    response.close()
                    response.release_conn()
        elif version_obj.source_type == "editor":
            editor_files = (version_obj.manifest or {}).get("_editor_files") or []
            pending_deletions = (version_obj.manifest or {}).get("pending_deletions") or []
            if editor_files:
                manifest = []
                for item in editor_files:
                    path = normalize_repo_path(item.get("path"))
                    target = worktree / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    content = str(item.get("content") or "")
                    target.write_text(content, encoding="utf-8")
                    manifest.append({"path": path, "size": len(content.encode("utf-8"))})
                for path in pending_deletions:
                    try:
                        (worktree / normalize_repo_path(path)).unlink(missing_ok=True)
                    except IsADirectoryError:
                        shutil.rmtree(worktree / normalize_repo_path(path), ignore_errors=True)
            else:
                target = worktree / version_obj.dockerfile
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(version_obj.dockerfile_content or "", encoding="utf-8")
                manifest = [{"path": version_obj.dockerfile, "size": len((version_obj.dockerfile_content or "").encode("utf-8"))}]
        else:
            raise BuildContextError("暂不支持该来源类型")

        commit_sha = _commit_worktree(worktree, version_obj.branch, version_obj.commit_message)
        archive_object = f"{BUILD_CONTEXT_ROOT}/{context.id}/archives/{commit_sha}.tar"
        size, digest = _archive_worktree(worktree, archive_object)
        version_obj.status = "ready"
        version_obj.object_name = archive_object
        version_obj.commit_sha = commit_sha
        version_obj.content_sha256 = digest
        version_obj.size = size
        version_obj.dockerfile_content = _read_dockerfile(worktree, version_obj.dockerfile)
        version_obj.manifest = {
            "files": manifest,
            "files_count": len(manifest),
            "text_files": _collect_text_cache(worktree, manifest),
        }
        version_obj.error_message = ""
        version_obj.save(update_fields=[
            "status",
            "object_name",
            "commit_sha",
            "content_sha256",
            "size",
            "dockerfile_content",
            "manifest",
            "error_message",
            "updated_at",
        ])
        context.latest_version = version_obj
        context.head_commit = commit_sha
        context.source_type = version_obj.source_type
        context.save(update_fields=["latest_version", "head_commit", "source_type", "updated_at"])
        return {"success": True, "version_id": str(version_obj.id), "commit_sha": commit_sha}
    except Exception as exc:
        Log.error(f"Build Context 版本物化失败: {version_id}: {exc}")
        version_obj.status = "failed"
        version_obj.error_message = str(exc)[:4000]
        version_obj.save(update_fields=["status", "error_message", "updated_at"])
        return {"success": False, "version_id": str(version_obj.id), "error": str(exc)}
    finally:
        shutil.rmtree(work_parent, ignore_errors=True)


def get_build_context_url(version_obj: ContainerImageBuildContextVersion) -> str:
    """构建上下文下载地址（Docker 构建客户端 / 节点消费）。

    降级模式的票据代理 URL 是站内相对路径，浏览器展示可解析，但构建
    客户端是本地/节点进程无法解析面，须绝对化后再下发。
    """
    if version_obj.status != "ready" or not version_obj.object_name:
        raise BuildContextError("Build Context 版本尚不可用")
    url = get_presigned_url(version_obj.object_name, expires=BUILD_CONTEXT_ARCHIVE_EXPIRES)
    if not url:
        raise BuildContextError("生成 Build Context 下载地址失败")
    return absolute_url(url) or url


def list_context_files(context: ContainerImageBuildContext, *, ref: str | None = None) -> dict:
    ref_value = str(ref or "").strip()
    version_obj = _resolve_context_version_for_ref(context, ref_value)
    if not version_obj:
        return {"ref": ref_value or context.default_branch, "files": []}
    files = []
    for item in (version_obj.manifest or {}).get("files") or []:
        path = str(item.get("path") or "")
        if not path:
            continue
        files.append({
            "path": path,
            "name": path.rsplit("/", 1)[-1],
            "size": int(item.get("size") or 0),
            "type": "file",
        })
    files.sort(key=lambda item: item["path"])
    return {"ref": ref_value or version_obj.version, "files": files}


def read_context_file(context: ContainerImageBuildContext, *, path: str, ref: str | None = None) -> dict:
    ref_value = str(ref or "").strip()
    safe_path = normalize_repo_path(path)
    version_obj = _resolve_context_version_for_ref(context, ref_value)
    if not version_obj:
        raise BuildContextError("Git 引用不存在或仓库为空")
    if safe_path == normalize_repo_path(version_obj.dockerfile) and version_obj.dockerfile_content:
        return {"ref": ref_value or version_obj.version, "path": safe_path, "content": version_obj.dockerfile_content}
    text_files = (version_obj.manifest or {}).get("text_files") or {}
    if safe_path in text_files:
        return {"ref": ref_value or version_obj.version, "path": safe_path, "content": str(text_files[safe_path] or "")}
    raise BuildContextError("该文件不是可在线编辑的UTF-8文本，或文件过大未缓存")


def _resolve_context_version_for_ref(context: ContainerImageBuildContext, ref: str | None) -> ContainerImageBuildContextVersion | None:
    value = str(ref or "").strip()
    queryset = context.versions.filter(status="ready").order_by("-created_at")
    if value:
        matched = queryset.filter(Q_version_ref(value)).first()
        if matched:
            return matched
    return context.latest_version if context.latest_version and context.latest_version.status == "ready" else queryset.first()


def Q_version_ref(value: str):
    from django.db.models import Q
    query = Q(version=value) | Q(branch=value) | Q(commit_sha=value)
    if len(value) >= 7:
        query |= Q(commit_sha__startswith=value)
    try:
        query |= Q(id=uuid.UUID(value))
    except (TypeError, ValueError):
        pass
    return query
