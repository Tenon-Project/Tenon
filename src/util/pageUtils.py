from src.util.logger import Log


DEFAULT_MAX_PAGE_SIZE = 1000


def parse_positive_int(value, default: int, maximum: int | None = None) -> int:
    """将输入解析为正整数，失败或小于 1 时返回默认值。

    Args:
        value: 待解析的原始值。
        default: 解析失败或非正数时的默认返回值。
        maximum: 可选的上限截断值。

    Returns:
        规范化后的正整数结果。
    """
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    if parsed < 1:
        return default
    if maximum is not None and parsed > maximum:
        return maximum
    return parsed


def parse_optional_int(value) -> int | None:
    """将输入解析为可空整数，为空或失败时返回 ``None``。

    Args:
        value: 待解析的原始值。

    Returns:
        解析后的整数，或 ``None``。
    """
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@Log.catch
def get_max_page(count: int, size: int) -> int:
    """计算给定总记录数与页大小对应的最大页数。

    Args:
        count: 记录总数。
        size: 每页记录数。

    Returns:
        总页数整数。
    """
    return (count + size - 1) // size


@Log.catch
def get_page_content(model, page: int, size: int):
    """获取查询集指定页的字典记录切片。

    Args:
        model: Django ``QuerySet`` 或模型管理器对象。
        page: 目标页码（从 1 开始）。
        size: 每页记录数。

    Returns:
        分页切片后的 ``values()`` 查询集。
    """
    total = model.count()
    max_page = get_max_page(total, size)
    if max_page >= page:
        pageStart = size * (page - 1)
        pageEnd = pageStart + size
    else:
        pageStart = total - size if not total - size < 0 else 0
        pageEnd = total
    return model.values()[pageStart:pageEnd]
