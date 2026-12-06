import logging
from src.apps.s3_storage.tickets import redact_ticket_path
from src.util.logger import Log


class InterceptHandler(logging.Handler):
    def emit(self, record):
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
