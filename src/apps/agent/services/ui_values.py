"""受控界面回答值的校验与规范化。

界面回答由模型或用户提交，字段类型与取值范围来自界面声明（`ui_spec`）。
本模块按控件类型逐项校验：文本长度、数值范围与步长、勾选项合法性、日期
时间边界。全部用 `Decimal` 计算，避免浮点误差让边界判定漂移。
"""
from __future__ import annotations

import math
import re
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation, localcontext
from zoneinfo import ZoneInfo


def _number(value: object) -> Decimal:
    """把入参收窄成有限十进制数。

    Args:
        value: 待校验的原始值；布尔值被显式排除，因为它是勾选语义而不是数值。

    Returns:
        Decimal: 有限且可转换为 float 的数值。

    Raises:
        ValueError: 类型不受支持、字符串不是数字字面量，或数值超出有限范围。
    """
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
    """把时刻字符串折算成自午夜起的秒数。

    Args:
        value: `HH:MM` 或 `HH:MM:SS[.微秒]` 形式的时刻；小时限 00-23，分秒限 00-59。

    Returns:
        Decimal: 当日秒数，含小数秒部分。

    Raises:
        ValueError: 格式不匹配时抛出。
    """
    match = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d)(\.\d{1,9})?)?", value)
    if match is None:
        raise ValueError("时间格式无效")
    return Decimal(int(match[1]) * 3600 + int(match[2]) * 60 + int(match[3] or 0)) + Decimal(match[4] or 0)


def _temporal(value: str, kind: str, time_zone: str) -> Decimal:
    """把日期、时刻或日期时间统一折算成绝对秒数。

    三种形态都折算到同一坐标（自 epoch 起的秒数），因此 `min` / `max` 可以
    直接比较大小。带 UTC 偏移的日期时间按偏移折算；不带偏移时按声明的
    `time_zone` 解释，落在夏令时空隙里的本地时间视为不存在。

    Args:
        value: 日期、时刻或日期时间字符串。
        kind: 时间形态（`date` / `time` / 其余按日期时间处理）。
        time_zone: 无偏移时使用的 IANA 时区名。

    Returns:
        Decimal: 绝对秒数（日期为当日序数乘 86400 加当日秒数再减时区偏移）。

    Raises:
        ValueError: 格式不匹配，或本地时间在该时区不存在时抛出。
    """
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
    """按控件类型校验单个回答值。

    校验规则完全由控件声明（`props`）驱动，本函数不引入任何默认约束：
    - `Input` / `DatePicker`：文本上限 4096 字符，空串直接放行（表示未填写）；
      `DatePicker` 按 `inputType` 折算成绝对秒数再比 `min` / `max`；
      `Input` 且 `inputType=number` 时走数值分支，否则只校验长度区间。
    - `Checkbox`：必须是布尔值。
    - `Slider`：数值且必须落在 `step` 的整数倍上。
    - 其余选择类控件：取值必须命中声明的选项且不得重复；`CheckboxGroup`
      收列表，其他收单值。

    Args:
        kind: 控件类型标识。
        props: 控件声明；`min` / `max` / `step` / `options` / `inputType` 等约束从此读取。
        value: 待校验的回答值。
        time_zone: 日期时间控件使用的 IANA 时区名，用于折算无偏移的本地时间。

    Raises:
        ValueError: 类型不符、长度越界、超出 `min` / `max`、不符合步长或选项非法时抛出。
    """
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
