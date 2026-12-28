"""由宿主能力网关支撑的 SDK 日志门面。

宿主会在 SDK 上下文中注入 ``log`` 能力，因此插件在宿主调用内运行时
``Log`` 会经该网关路由。但大量插件服务代码也在调用之外运行——worker
处理器、调度器触发、后台协调器以及单元测试。这些场景没有绑定上下文，
因此直接回退到宿主的 Loguru 日志器而不是抛错。日志绝不能成为后台
任务死亡的原因。
"""
from __future__ import annotations

from src.plugin_sdk.runtime import get_context


def _host_log():
    """懒导入并返回宿主 Loguru ``Log`` 门面。

    放在函数内部是为了让 SDK 在不携带宿主包的环境中仍可导入
    （该导入只在首次写日志时执行）。
    """
    try:
        from src.util.logger import Log as _HostLog  # type: ignore
        return _HostLog
    except Exception:
        return None


class Log:
    """插件统一日志门面；优先走宿主上下文，缺失时回退宿主日志器。"""

    @staticmethod
    def debug(message, **fields):
        """写入 debug 级别日志。"""
        return Log._emit('debug', message, **fields)

    @staticmethod
    def info(message, **fields):
        """写入 info 级别日志。"""
        return Log._emit('info', message, **fields)

    @staticmethod
    def warning(message, **fields):
        """写入 warning 级别日志。"""
        return Log._emit('warning', message, **fields)

    @staticmethod
    def error(message, **fields):
        """写入 error 级别日志。"""
        return Log._emit('error', message, **fields)

    @staticmethod
    def exception(message, **fields):
        """写入 exception 级别日志（附带异常堆栈）。"""
        return Log._emit('exception', message, **fields)

    success = info

    @staticmethod
    def add(*args, **kwargs):
        """向宿主日志系统注册日志 sink。"""
        host_log = _host_log()
        if host_log is None:
            raise RuntimeError('宿主日志系统不可用，无法注册日志 sink')
        return host_log.add(*args, **kwargs)

    @staticmethod
    def remove(*args, **kwargs):
        """从宿主日志系统移除日志 sink。"""
        host_log = _host_log()
        if host_log is None:
            raise RuntimeError('宿主日志系统不可用，无法移除日志 sink')
        return host_log.remove(*args, **kwargs)

    @staticmethod
    def _emit(level: str, message, **fields):
        """按级别分发日志：宿主上下文网关 → 宿主日志器 → 标准库。"""
        try:
            message = str(message)
        except Exception:
            message = f"<unprintable {type(message).__name__}>"
        # 绑定了宿主调用时，优先使用宿主上下文的日志网关。
        try:
            ctx = get_context()
        except RuntimeError:
            ctx = None
        if ctx is not None:
            try:
                log = ctx.log
            except AttributeError:
                log = None
            if log is not None:
                if level == 'debug':
                    return log.debug(message, **fields)
                if level == 'info':
                    return log.info(message, **fields)
                if level == 'warning':
                    return log.warning(message, **fields)
                if level == 'error':
                    return log.error(message, **fields)
                if level == 'exception':
                    return log.exception(message, **fields)
                raise ValueError(f'未知日志级别: {level}')
        # 回退：直接路由到宿主 Loguru 日志器。
        host_log = _host_log()
        if host_log is not None:
            if level == 'debug':
                return host_log.debug(message, **fields)
            if level == 'info':
                return host_log.info(message, **fields)
            if level == 'warning':
                return host_log.warning(message, **fields)
            if level == 'error':
                return host_log.error(message, **fields)
            if level == 'exception':
                return host_log.exception(message, **fields)
            raise ValueError(f'未知日志级别: {level}')
        # 最后兜底：标准库 logging，确保消息不会被静默丢弃。
        import logging as _logging
        logger = _logging.getLogger('src.plugin_sdk')
        if level == 'exception':
            return logger.exception(message)
        handlers = {
            'debug': logger.debug,
            'info': logger.info,
            'warning': logger.warning,
            'error': logger.error,
        }
        return handlers[level](message)
