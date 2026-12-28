"""TDengine 访问层异常定义。"""

class TDengineError(Exception):
    """TDengine 基础异常。"""


class TDengineConnectionError(TDengineError):
    """TDengine 连接失败。"""


class TDengineQueryError(TDengineError):
    """TDengine SQL 执行或查询失败。"""


class TDengineSchemaError(TDengineError):
    """TDengine schema 初始化失败。"""
