"""私有同步有界批量插件 API 的声明元数据处理，仅按声明生效而非全局上限。"""

import base64
import binascii
import json
import re
from collections.abc import Mapping

MAX_RAW = 512 * 1024
MAX_SERIALIZED = 750_000
MAX_META = 16 * 1024
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,99}")
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def normalize_bulk_spec(value, *, response=False):
    """校验并归一化批量 API 声明规格。

    Args:
        value: 待校验的声明字典。
        response: 是否为响应侧声明（响应侧允许 allow_empty）。

    Returns:
        归一化后的规格字典。

    Raises:
        ValueError: 声明结构或限额非法时抛出。
    """
    if type(value) is not dict or set(value) - {"allow_empty"} != {
        "callers",
        "body_field",
        "fields",
        "max_raw_bytes",
        "max_serialized_bytes",
    }:
        raise ValueError("private bulk declaration invalid")
    callers = value["callers"]
    fields = value["fields"]
    body = value["body_field"]
    if (
        type(callers) is not list
        or not 1 <= len(callers) <= 8
        or any(type(v) is not str or _NAME.fullmatch(v) is None for v in callers)
        or len(set(callers)) != len(callers)
        or type(fields) is not list
        or not 2 <= len(fields) <= 16
        or any(type(v) is not str or _FIELD.fullmatch(v) is None for v in fields)
        or len(set(fields)) != len(fields)
        or type(body) is not str
        or body not in fields
        or type(value.get("allow_empty", False)) is not bool
        or value.get("allow_empty", False)
        and not response
        or type(value["max_raw_bytes"]) is not int
        or not 1 <= value["max_raw_bytes"] <= MAX_RAW
        or type(value["max_serialized_bytes"]) is not int
        or not 32768 <= value["max_serialized_bytes"] <= MAX_SERIALIZED
        or value["max_serialized_bytes"] < ((value["max_raw_bytes"] + 2) // 3) * 4
    ):
        raise ValueError("private bulk declaration limits invalid")
    return {
        "allow_empty": value.get("allow_empty", False),
        "callers": tuple(callers),
        "body_field": body,
        "fields": tuple(fields),
        "max_raw_bytes": value["max_raw_bytes"],
        "max_serialized_bytes": value["max_serialized_bytes"],
    }


def is_declared_bulk_api(manifest, api_name):
    """判断清单中是否声明了指定名称的批量 API。

    Args:
        manifest: 插件清单映射。
        api_name: 待查询的 API 名称。

    Returns:
        存在批量请求或响应声明时返回 True，否则返回 False。
    """
    # 在解析请求载荷或评估调用方权限之前，先依据可信的已注册路由元数据决定是否进行敏感处理。
    if not isinstance(manifest, Mapping):
        return False
    return any(
        isinstance(x, Mapping)
        and x.get("name") == api_name
        and ("bulk_request" in x or "bulk_response" in x)
        for x in manifest.get("plugin_apis", [])
    )


def declared_bulk_api(manifest, api_name):
    """从清单中提取指定 API 的批量请求与响应声明规格。

    Args:
        manifest: 插件清单映射。
        api_name: 待查询的 API 名称。

    Returns:
        (请求规格, 响应规格) 二元组；未声明时返回 (None, None)。

    Raises:
        PermissionError: 同名声明存在多条、无法判定时抛出。
    """
    if not isinstance(manifest, Mapping):
        return None, None
    matches = [
        x
        for x in manifest.get("plugin_apis", [])
        if isinstance(x, Mapping) and x.get("name") == api_name
    ]
    if len(matches) > 1:
        raise PermissionError("private API declaration ambiguous")
    if not matches:
        return None, None
    entry = matches[0]
    return tuple(
        normalize_bulk_spec(entry[k], response=k == "bulk_response")
        if k in entry
        else None
        for k in ("bulk_request", "bulk_response")
    )


def validate_bulk_value(data, spec):
    """校验批量数据载荷的形状、大小与 Base64 编码合法性。

    Args:
        data: 待校验的批量数据字典。
        spec: 归一化后的批量声明规格。

    Returns:
        解码后原始数据的字节长度。

    Raises:
        ValueError: 形状、大小、元数据或编码非法时抛出。
    """
    # 失败详情中绝不包含参数数据或动态字段值。
    if type(data) is not dict or set(data) != set(spec["fields"]):
        raise ValueError("private bulk shape invalid")
    body = data[spec["body_field"]]
    if type(body) is not str or len(body) > ((spec["max_raw_bytes"] + 2) // 3) * 4:
        raise ValueError("private bulk size invalid")
    metadata = {k: v for k, v in data.items() if k != spec["body_field"]}
    if any(type(v) not in (str, int, bool) for v in metadata.values()):
        raise ValueError("private bulk metadata invalid")
    if (
        len(json.dumps(metadata, ensure_ascii=False, separators=(",", ":")).encode())
        > MAX_META
    ):
        raise ValueError("private bulk metadata exceeds limit")
    if (
        len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode())
        > spec["max_serialized_bytes"]
    ):
        raise ValueError("private bulk serialized size invalid")
    try:
        raw = base64.b64decode(body, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("private bulk encoding invalid") from None
    if (
        not (0 if spec["allow_empty"] else 1) <= len(raw) <= spec["max_raw_bytes"]
        or base64.b64encode(raw).decode("ascii") != body
    ):
        raise ValueError("private bulk encoding or size invalid")
    return len(raw)


def assert_bulk_caller(caller, request, response, approval):
    """断言调用方获得批量 API 的精确授权。

    Args:
        caller: 当前调用方标识。
        request: 批量请求声明规格（可为 None）。
        response: 批量响应声明规格（可为 None）。
        approval: 审批标志，必须为 True。

    Raises:
        PermissionError: 调用方不在声明列表内或未获审批时抛出。
    """
    if not (request or response):
        return
    if (
        any(
            caller not in spec["callers"]
            for spec in (request, response)
            if spec is not None
        )
        or approval is not True
    ):
        raise PermissionError("private bulk API requires exact caller approval")
