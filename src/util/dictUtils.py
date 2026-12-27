def get_key_by_value(dictionary, value, first=False):
    """根据值反向查找字典中对应的键。

    Args:
        dictionary: 待查找的目标字典。
        value: 要匹配的目标值。
        first: 为 True 时仅返回首个匹配键，未找到时返回 ``None``。

    Returns:
        匹配到的单个键、``None``，或所有匹配键组成的列表。
    """
    keys = []
    if first and value not in dictionary.values():
        return None
    for key, val in dictionary.items():
        if val == value:
            keys.append(key)
            if first:
                return key
    return keys


def append_to_dict(dictionary, data):
    """将 ``data`` 的键值合并更新进 ``dictionary`` 并返回原字典。

    Args:
        dictionary: 被就地更新的目标字典。
        data: 待合并的新增键值对映射。

    Returns:
        更新后的 ``dictionary`` 引用。
    """
    dictionary.update(data)
    return dictionary
