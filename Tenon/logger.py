import logging
from src.apps.s3_storage.tickets import redact_ticket_path
from src.util.logger import Log


class InterceptHandler(logging.Handler):
    """将标准库日志记录转发至 Loguru 的处理器。"""

    def emit(self, record):
        """将标准库 ``LogRecord`` 经票据路径脱敏后写入 Loguru。

        Args:
            record: 标准库日志记录对象。
        """
        try:
            level = Log.level(record.levelname).name
        except ValueError:
            level = record.levelno

        frame, depth = logging.currentframe(), 2
        while frame.f_code.co_filename == logging.__file__:
            frame = frame.f_back
            depth += 1

        message = record.getMessage()
        public_message = redact_ticket_path(message)
        exception = record.exc_info if message == public_message else None
        Log.opt(depth=depth, exception=exception).log(level, public_message)
