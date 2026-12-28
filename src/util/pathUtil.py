"""Web 请求路径的归类判定工具。"""

import re


class URL_PathUtil:
    """
    Web路径实用工具
    """
    __path: str

    def __init__(self, path: str):
        """初始化路径工具。

        Args:
            path: 待判定的请求路径。
        """
        self.__path = path

    def is_node_path(self) -> bool:
        """判断是否为节点相关路径。"""
        return re.match(r".*/node/.*", self.__path) is not None

    def is_admin_path(self) -> bool:
        """判断是否为 Django 管理后台路径。"""
        return re.match(r"^/admin/*.*", self.__path) is not None

    def is_api_path(self) -> bool:
        """判断是否为 API 接口路径。"""
        return re.match(r".*/api/.*", self.__path) is not None