from typing import Any


def is_exist_by_list_index(target: list, index: int, element: Any) -> bool:
    """判断列表中各元素的指定下标处是否存在目标值。

    Args:
        target: 待检索的元素序列列表。
        index: 子元素中待比对的下标。
        element: 目标匹配值。

    Returns:
        存在匹配项返回 ``True``，否则返回 ``False``。
    """
    for i in target:
        if element == i[index]:
            return True
    return False



def is_exist_by_double_list(target: list, element: Any) -> bool:
    """判断二维列表中是否存在目标元素。

    Args:
        target: 待检索的二维列表。
        element: 目标匹配值。

    Returns:
        任意子列表包含 ``element`` 时返回 ``True``，否则返回 ``False``。
    """
    for i in target:
        if element in i:
            return True
    return False


def is_exist_by_double_list_index(target: list, index: int, element: Any) -> bool:
    """判断二维列表各子元素指定下标容器中是否包含目标值。

    Args:
        target: 待检索的二维列表。
        index: 子元素中待检查成员关系的下标。
        element: 目标匹配值。

    Returns:
        命中时返回 ``True``，否则返回 ``False``。
    """
    for i in target:
        if element in i[index]:
            return True
    return False
