"""Private synchronous bounded bulk plugin API metadata, never a global cap."""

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
    # Decide sensitive handling from trusted registered route metadata before
    # parsing request payload or evaluating caller permissions.
    if not isinstance(manifest, Mapping):
        return False
    return any(
        isinstance(x, Mapping)
        and x.get("name") == api_name
        and ("bulk_request" in x or "bulk_response" in x)
        for x in manifest.get("plugin_apis", [])
    )


def declared_bulk_api(manifest, api_name):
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
    # Never include argument data or dynamic field values in failure details.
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
