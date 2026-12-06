from __future__ import annotations

import math
import re
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation, localcontext
from zoneinfo import ZoneInfo


def _number(value: object) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError("数值字段内容无效")
    if isinstance(value, str) and not re.fullmatch(r"-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", value):
        raise ValueError("数值字段内容无效")
    try:
        result = Decimal(str(value))
        if not result.is_finite() or not math.isfinite(float(result)):
            raise ValueError("数值字段内容无效")
        return result
    except (InvalidOperation, OverflowError) as error:
        raise ValueError("数值字段内容无效") from error


def _clock(value: str) -> Decimal:
    match = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d)(\.\d{1,9})?)?", value)
    if match is None:
        raise ValueError("时间格式无效")
    return Decimal(int(match[1]) * 3600 + int(match[2]) * 60 + int(match[3] or 0)) + Decimal(match[4] or 0)


def _temporal(value: str, kind: str, time_zone: str) -> Decimal:
    if kind == "time":
        return _clock(value)
    if kind == "date":
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise ValueError("日期格式无效")
        return Decimal(date.fromisoformat(value).toordinal())
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?)(Z|[+-]\d{2}:\d{2})?", value)
    if match is None:
        raise ValueError("日期时间格式无效")
    day = date.fromisoformat(match[1])
    seconds = _clock(match[2])
    offset = match[3]
    if offset:
        shift = Decimal(0) if offset == "Z" else _clock(offset[1:]) * (1 if offset[0] == "+" else -1)
    else:
        wall = datetime.combine(day, datetime.min.time()).replace(hour=int(seconds // 3600), minute=int(seconds % 3600 // 60), second=int(seconds % 60))
        local = wall.replace(tzinfo=ZoneInfo(time_zone))
        if local.astimezone(timezone.utc).astimezone(local.tzinfo).replace(tzinfo=None) != wall:
            raise ValueError("该本地时间不存在")
        shift = Decimal(int(local.utcoffset().total_seconds()))
    return Decimal(day.toordinal() * 86400) + seconds - shift


def validate_field_value(kind: str, props: dict[str, object], value: object, time_zone: str = "UTC") -> None:
    if kind in {"Input", "DatePicker"}:
        if not isinstance(value, str) or len(value) > 4096:
            raise ValueError("文本字段内容无效")
        if value == "":
            return
        if kind == "DatePicker":
            temporal_kind = str(props.get("inputType", "date"))
            parsed = _temporal(value, temporal_kind, time_zone)
            if (props.get("min") and parsed < _temporal(str(props["min"]), temporal_kind, time_zone)) or (props.get("max") and parsed > _temporal(str(props["max"]), temporal_kind, time_zone)):
                raise ValueError("日期时间超出范围")
            return
        if props.get("inputType") != "number":
            if len(value) < int(props.get("minLength", 0)) or len(value) > int(props.get("maxLength", 4096)):
                raise ValueError("文本长度不符合要求")
            return
        number = _number(value)
    elif kind == "Checkbox":
        if not isinstance(value, bool):
            raise ValueError("勾选字段内容无效")
        return
    elif kind == "Slider":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("数值字段内容无效")
        number = _number(value)
        step = _number(props.get("step", 1))
        if step <= 0:
            raise ValueError("数值步长无效")
        with localcontext() as context:
            context.prec = 700
            if (number - _number(props["min"])) % step:
                raise ValueError("数值不符合步长")
    else:
        choices = [item.get("value") for item in props.get("options", []) if isinstance(item, dict)]
        selected = value if kind == "CheckboxGroup" else [value]
        if not isinstance(selected, list) or any(not isinstance(item, str) or item not in choices for item in selected) or len(set(selected)) != len(selected):
            raise ValueError("选择项无效")
        return
    if ("min" in props and number < _number(props["min"])) or ("max" in props and number > _number(props["max"])):
        raise ValueError("数值字段超出范围")
