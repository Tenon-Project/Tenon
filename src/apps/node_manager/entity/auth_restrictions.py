"""节点登录认证限制的实体，承载使能标志、限制方式与限制值。"""


class AuthRestrictions:
    """节点认证限制的数据载体：是否启用、限制方式与限制值。"""

    enable: bool
    method: int
    value: str

    def __init__(self, enable: bool, method: int, value: str):
        """记录认证限制的使能标志、限制方式与限制值。"""
        self.enable = enable
        self.method = method
        self.value = value

