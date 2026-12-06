from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from django.conf import settings


INSTALL_LOGGER_NAME = "install"
INSTALL_LOG_FILE = Path(settings.BASE_DIR) / "data" / "logs" / "install.log"
INSTALL_LOG_HANDLER_NAME = "tenon.install.rotating"


def get_install_logger() -> logging.Logger:
    """Return the install logger with a bounded rotating file handler."""

    logger = logging.getLogger(INSTALL_LOGGER_NAME)
    for handler in logger.handlers:
        if handler.name == INSTALL_LOG_HANDLER_NAME:
            return logger

    INSTALL_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        INSTALL_LOG_FILE,
        maxBytes=int(settings.INSTALL_LOG_MAX_BYTES),
        backupCount=int(settings.INSTALL_LOG_BACKUP_COUNT),
        encoding="utf-8",
    )
    handler.name = INSTALL_LOG_HANDLER_NAME
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger
