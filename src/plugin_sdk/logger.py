"""SDK logger facade backed by the host capability gateway.

The host injects a ``log`` capability onto the SDK context, so when a plugin
runs inside a host invocation ``Log`` routes through that gateway. However a
lot of plugin service code also runs outside an invocation — worker handlers,
scheduler ticks, background reconcilers, and unit tests. In those cases there
is no bound context, so we fall back to the host's Loguru logger directly
rather than raising. Logging must never be the reason a background task dies.
"""
from __future__ import annotations

from src.plugin_sdk.runtime import get_context


def _host_log():
    """Return the host Loguru ``Log`` facade, importing lazily.

    Kept inside a function so the SDK stays importable in environments that do
    not ship the host package (the import only runs on first log call).
    """
    try:
        from src.util.logger import Log as _HostLog  # type: ignore
        return _HostLog
    except Exception:
        return None


class Log:
    @staticmethod
    def debug(message, **fields):
        return Log._emit('debug', message, **fields)

    @staticmethod
    def info(message, **fields):
        return Log._emit('info', message, **fields)

    @staticmethod
    def warning(message, **fields):
        return Log._emit('warning', message, **fields)

    @staticmethod
    def error(message, **fields):
        return Log._emit('error', message, **fields)

    @staticmethod
    def exception(message, **fields):
        return Log._emit('exception', message, **fields)

    success = info

    @staticmethod
    def add(*args, **kwargs):
        host_log = _host_log()
        if host_log is None:
            raise RuntimeError('宿主日志系统不可用，无法注册日志 sink')
        return host_log.add(*args, **kwargs)

    @staticmethod
    def remove(*args, **kwargs):
        host_log = _host_log()
        if host_log is None:
            raise RuntimeError('宿主日志系统不可用，无法移除日志 sink')
        return host_log.remove(*args, **kwargs)

    @staticmethod
    def _emit(level: str, message, **fields):
        try:
            message = str(message)
        except Exception:
            message = f"<unprintable {type(message).__name__}>"
        # Prefer the host context's log gateway when a host invocation is bound.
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
        # Fallback: route straight to the host Loguru logger.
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
        # Last resort: stdlib logging so messages are never silently dropped.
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
