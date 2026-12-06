from src.util.logger import Log


DEFAULT_MAX_PAGE_SIZE = 1000


def parse_positive_int(value, default: int, maximum: int | None = None) -> int:
    """
    将输入解析为正整数，失败时返回默认值。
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
    """
    将输入解析为可空整数，失败时返回 None。
    """
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@Log.catch
def get_max_page(count: int, size: int) -> int:
    """
    获取最大页数
    :param count: 总条数
    :param size: 页大小
    :return: 共x页
    """
    return (count + size - 1) // size


@Log.catch
def get_page_content(model, page: int, size: int):
    """
    获取指定页内容
    :param model: Model实体
    :param page: 页码
    :param size: 页大小
    :return:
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
