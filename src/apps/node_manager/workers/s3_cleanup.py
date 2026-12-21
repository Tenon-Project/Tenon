"""节点删除后的异步 S3 产物清理任务。"""
from __future__ import annotations

from src.apps.workers.task_queue import task_handler
from src.util.logger import Log
from src.util.s3Utils import delete_file_from_s3


@task_handler("node_manager.s3_objects.cleanup")
def cleanup_node_s3_objects(payload: dict) -> dict[str, int]:
    """异步清理已删除节点关联的 S3 对象（诊断包、终端录像 .cast 等）。"""
    if not isinstance(payload, dict) or not set(payload.keys()).issubset({"node_uuid", "object_keys"}):
        raise ValueError("S3 对象清理任务载荷包含非法字段")

    raw_keys = payload.get("object_keys")
    if not isinstance(raw_keys, list):
        raise ValueError("S3 对象清理任务缺少 object_keys 列表")

    node_uuid = str(payload.get("node_uuid") or "").strip()
    seen: set[str] = set()
    keys: list[str] = []
    for item in raw_keys:
        if not isinstance(item, str):
            raise ValueError("object_keys 元素必须为字符串")
        cleaned = item.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            keys.append(cleaned)

    deleted = 0
    failed = 0
    for key in keys:
        try:
            delete_file_from_s3(key)
            deleted += 1
        except Exception as exc:
            failed += 1
            Log.warning(f"[NodeDelete] 异步清理 S3 对象失败 node={node_uuid} key={key}: {exc}")

    return {"deleted": deleted, "failed": failed}
