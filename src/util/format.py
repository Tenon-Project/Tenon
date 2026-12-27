def format_bytes(size):
    """将字节数格式化为带单位的可读字符串（B/KB/MB/GB/TB）。

    Args:
        size: 原始字节数值。

    Returns:
        保留两位小数并附带单位的字符串。
    """
    power = 1024
    n = 0
    power_labels = {0: 'B', 1: 'KB', 2: 'MB', 3: 'GB', 4: 'TB'}

    while size >= power and n < len(power_labels) - 1:
        size /= power
        n += 1

    return f"{size:.2f} {power_labels[n]}"
