"""节点列表导入本地暂存文件的有界清理服务。"""
from __future__ import annotations

import os
import time

from src.util.uploadFile import (
    DEFAULT_UPLOAD_TEMP_CLEANUP_LIMIT,
    DEFAULT_UPLOAD_TEMP_TTL_SECONDS,
    UploadTempCleanupResult,
    cleanup_stale_upload_files,
)


IMPORT_NODE_LIST_TEMP_DIRECTORY = os.path.join(
    os.getcwd(),
    "data",
    "temp",
    "import_node_list",
)


def cleanup_stale_node_import_uploads(
    *,
    now_timestamp: float | None = None,
    limit: int = DEFAULT_UPLOAD_TEMP_CLEANUP_LIMIT,
) -> UploadTempCleanupResult:
    """清理超过 24 小时的上传块及节点导入预览文件。"""

    return cleanup_stale_upload_files(
        merged_output_dir=IMPORT_NODE_LIST_TEMP_DIRECTORY,
        now_timestamp=time.time() if now_timestamp is None else now_timestamp,
        ttl_seconds=DEFAULT_UPLOAD_TEMP_TTL_SECONDS,
        limit=limit,
    )


__all__ = [
    "IMPORT_NODE_LIST_TEMP_DIRECTORY",
    "cleanup_stale_node_import_uploads",
]
