import base64


def get_file_size(base64_string):
    """计算 Base64 编码字符串解码后的文件字节大小。

    Args:
        base64_string: Base64 编码的文件内容字符串。

    Returns:
        解码后的原始字节长度。
    """
    file_data = base64.b64decode(base64_string)
    file_size = len(file_data)

    return file_size