"""B2 隔离库验证用临时 settings：只把 SQLite 落到隔离文件，其余继承 ``Tenon.settings``。

用法（从主仓根目录）::

    DJANGO_SETTINGS_MODULE=Tenon.settings_b2_isolated SQLITE_DB_PATH_OVERRIDE=<path> \\
        .venv/bin/python manage.py migrate package_proxy

先导入基 settings 再覆盖（导入顺序颠倒会被 ``import *`` 洗掉）；
SQLite 引擎时同步重建 ``DATABASES``，因为 ``NAME`` 在导入期已固化。
本模块不承载业务差异，仅供迁移链在隔离库上验证，不随业务发布使用。
"""

import os
from pathlib import Path

from Tenon.settings import *  # noqa: F401,F403,E403

_SQLITE_ENGINE = "django.db.backends.sqlite3"

if DATABASES["default"]["ENGINE"] == _SQLITE_ENGINE:  # noqa: F405
    SQLITE_DB_PATH = Path(os.environ["SQLITE_DB_PATH_OVERRIDE"])
    DATABASES = {
        "default": {
            "ENGINE": _SQLITE_ENGINE,
            "NAME": SQLITE_DB_PATH,
            "OPTIONS": dict(DATABASES["default"].get("OPTIONS", {})),  # noqa: F405
        }
    }
else:
    raise RuntimeError(
        "settings_b2_isolated 仅支持 SQLite 隔离验证；"
        "当前 DATABASES 非默认 SQLite（检查 DATABASE_URL/TENON_FORCE_SQLITE）"
    )
