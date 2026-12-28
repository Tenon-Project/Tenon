"""归一化 RustFS 桶清单响应为逐行 JSON 输出。

从标准读取 RustFS 桶清单文档，校验其结构后把每个对象转换为
统一的紧凑 JSON 行输出，供下游部署流程消费。
"""
import json
import sys


def normalize_item(item):
    """校验并归一化单条 RustFS 清单对象。

    Args:
        item: 待归一化的清单对象字典。

    Returns:
        字段名统一为驼峰式的归一化对象字典。

    Raises:
        SystemExit: 对象缺失、类型非法或字段格式错误时退出。
    """
    if not isinstance(item, dict):
        raise SystemExit("RustFS inventory item is malformed")
    key = item.get("key")
    version_id = item.get("version_id")
    is_delete_marker = item.get("is_delete_marker")
    is_latest = item.get("is_latest")
    last_modified = item.get("last_modified")
    size_bytes = item.get("size_bytes")
    if not isinstance(key, str) or not key:
        raise SystemExit("RustFS inventory key is missing")
    if not isinstance(version_id, str) or not version_id:
        raise SystemExit("RustFS inventory version is missing")
    if not isinstance(is_delete_marker, bool) or not isinstance(is_latest, bool):
        raise SystemExit("RustFS inventory flags are malformed")
    if not isinstance(last_modified, str) or not last_modified:
        raise SystemExit("RustFS inventory modification time is missing")
    if not isinstance(size_bytes, int) or size_bytes < 0:
        raise SystemExit("RustFS inventory size is malformed")
    return {
        "isDeleteMarker": is_delete_marker,
        "isLatest": is_latest,
        "key": key,
        "lastModified": last_modified,
        "size": size_bytes,
        "type": "file",
        "versionId": version_id,
    }


def main():
    """从标准输入读取清单文档并逐条归一化输出。

    Raises:
        SystemExit: 输入不是合法 JSON、模式不符或清单被截断时退出。
    """
    try:
        document = json.load(sys.stdin)
    except json.JSONDecodeError as error:
        raise SystemExit("RustFS inventory response is invalid") from error
    if not isinstance(document, dict) or set(document) != {"items", "truncated"}:
        raise SystemExit("RustFS inventory response schema is invalid")
    if document["truncated"] is not False or not isinstance(document["items"], list):
        raise SystemExit("RustFS inventory response is incomplete")
    for item in document["items"]:
        print(json.dumps(normalize_item(item), sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
