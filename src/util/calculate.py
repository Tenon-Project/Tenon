def calculate_percentage(current_value, maximum_value, index: int = 1):
    """计算当前值占最大值的百分比并按指定小数位四舍五入。

    Args:
        current_value: 当前数值。
        maximum_value: 最大基数（需非零）。
        index: 保留的小数位数。

    Returns:
        四舍五入后的百分比数值。
    """
    return round((current_value / maximum_value) * 100, index)

def reverse_value(x, min_value, max_value):
    """将数值在 ``[min_value, max_value]`` 区间内做对称翻转。

    Args:
        x: 待翻转的输入数值。
        min_value: 区间下界。
        max_value: 区间上界。

    Returns:
        翻转后的对应数值。
    """
    return (max_value - x) + min_value