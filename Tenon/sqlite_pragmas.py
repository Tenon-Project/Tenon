"""SQLite 开发环境连接初始化。

SQLite 是 DEBUG 模式的默认数据库；多进程（runserver / worker / scheduler）
并发读写时默认配置有两个致命弱点：

- ``journal_mode=delete``：写事务锁全库，读写互斥；
- ``busy_timeout=0``：遇到锁立即抛 ``database is locked``，不等待。

通过 ``connection_created`` 信号在每个新连接上设置 WAL 日志模式与
busy_timeout；WAL 允许读写并发、busy_timeout 让短暂锁冲突自动等待而非
直接失败。生产环境（PostgreSQL/MySQL）不受影响。

事务起始模式（``BEGIN IMMEDIATE``）在 ``settings.py`` 的 ``DATABASES`` OPTIONS 里
统一注入：WAL 下先读建快照、后写升级锁会得到 ``SQLITE_BUSY_SNAPSHOT``，
该错误不受 busy_timeout 控制立即失败；IMMEDIATE 让事务第一条语句就持写锁，
从机制上消灭这一类锁冲突。
"""

from django.db.backends.signals import connection_created
from django.dispatch import receiver


@receiver(connection_created)
def _init_sqlite_pragmas(sender, connection, **kwargs):
    """为新建立的 SQLite 连接启用 WAL 日志模式与 ``busy_timeout``。

    Args:
        sender: Django 传入的信号发送方类。
        connection: Django 数据库连接对象；仅 ``vendor == 'sqlite'`` 时生效。
        **kwargs: 当前处理器忽略的额外信号关键字参数。
    """
    if connection.vendor != "sqlite":
        return
    with connection.cursor() as cursor:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA busy_timeout=5000")
