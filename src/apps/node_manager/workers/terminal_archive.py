"""终端录像归档任务。"""
from __future__ import annotations

import os
import stat
import uuid

from django.apps import apps

from src.apps.workers.errors import RetryableTaskError
from src.apps.workers.task_queue import task_handler
from src.util import s3Utils


@task_handler("node_manager.terminal_record.archive")
def archive_terminal_record(payload: dict) -> dict[str, str]:
    """将单个终端录像文件安全上传到 S3 对象存储。

    Args:
        payload: 含 node_uuid 与 session_id 的任务载荷。

    Returns:
        含 object_key 的上传结果字典。

    Raises:
        ValueError: 载荷无效、UUID 非法或录像路径不是普通文件。
        RuntimeError: 当前平台不支持安全打开文件（缺 O_NOFOLLOW）。
        RetryableTaskError: 目录/文件暂不可用或上传失败，按 retry_after 重试。
    """
    if not isinstance(payload, dict) or set(payload) != {"node_uuid", "session_id"}:
        raise ValueError("终端录像归档任务载荷无效")

    try:
        node_uuid = str(uuid.UUID(str(payload["node_uuid"])))
        session_id = str(uuid.UUID(str(payload["session_id"])))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("终端录像归档任务 UUID 无效") from exc

    base_dir = os.path.realpath(apps.get_app_config("node_manager").terminal_record_save_dir)
    no_follow = getattr(os, "O_NOFOLLOW", None)
    if no_follow is None:
        raise RuntimeError("当前平台不支持安全打开终端录像文件")
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    try:
        base_fd = os.open(base_dir, os.O_RDONLY | directory_flag)
    except FileNotFoundError as exc:
        raise RetryableTaskError("终端录像根目录暂不可用", retry_after=5) from exc
    try:
        node_fd = os.open(node_uuid, os.O_RDONLY | directory_flag | no_follow, dir_fd=base_fd)
    except FileNotFoundError as exc:
        raise RetryableTaskError("终端录像目录暂不可用", retry_after=5) from exc
    finally:
        os.close(base_fd)
    try:
        record_fd = os.open(
            f"{session_id}.cast",
            os.O_RDONLY | no_follow | getattr(os, "O_NONBLOCK", 0),
            dir_fd=node_fd,
        )
    except FileNotFoundError as exc:
        raise RetryableTaskError("终端录像文件暂不可用", retry_after=5) from exc
    finally:
        os.close(node_fd)

    object_key = f"node_terminal_records/{node_uuid}/{session_id}.cast"
    with os.fdopen(record_fd, "rb") as record_file:
        if not stat.S_ISREG(os.fstat(record_file.fileno()).st_mode):
            raise ValueError("终端录像路径不是普通文件")
        file_size = os.fstat(record_file.fileno()).st_size
        if not s3Utils.upload_stream_to_s3(
            record_file,
            object_key,
            length=file_size,
            content_type="application/x-asciicast",
        ):
            raise RetryableTaskError("终端录像归档失败", retry_after=30)

    return {"object_key": object_key}
