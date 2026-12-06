import base64


def get_file_size(base64_string):
    """获取文件大小"""
    file_data = base64.b64decode(base64_string)
    file_size = len(file_data)

    return file_size