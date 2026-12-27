import os

from django.conf import settings


def get_tdengine_config() -> dict:
    """读取 TDengine 运行配置。

    空串 URL 与未设置等价（= 未配置，遥测降级主库）。注意 ``cfg.get(
    'URL', 默认)`` 在 key 存在但值为空串时会返回空串——这正是默认值
    翻转后 settings.TDENGINE['URL'] 可能为空的原因，必须用 ``or ''``
    链而不是 get 默认值，且不得在此兜底 localhost（否则"未配置"语义
    失效，插件查询会在空/错 URL 上崩）。

    Returns:
        包含 url、user、password、database、keep_days 的配置字典。
    """
    cfg = settings.TDENGINE
    return {
        'url': os.getenv('TDENGINE_URL') or cfg.get('URL') or '',
        'user': os.getenv('TDENGINE_USER') or cfg.get('USER') or 'root',
        'password': (os.getenv('TDENGINE_PASSWORD') if 'TDENGINE_PASSWORD' in os.environ else None) or cfg.get('PASSWORD') or 'taosdata',
        'database': os.getenv('TDENGINE_DB') or cfg.get('DATABASE') or 'tenon',
        'keep_days': int(os.getenv('TDENGINE_KEEP_DAYS') or cfg.get('KEEP_DAYS') or 180),
    }
