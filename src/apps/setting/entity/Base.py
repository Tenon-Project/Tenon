import os
import threading


class SingletonMeta(type):
    """基于可重入锁的线程安全单例元类。"""

    _instances = {}
    _lock = threading.RLock()

    def __call__(cls, *args, **kwargs):
        """返回 ``cls`` 的唯一缓存实例，不存在时加锁创建。

        Args:
            *args: 传递给类构造函数的位置参数。
            **kwargs: 传递给类构造函数的关键字参数。

        Returns:
            ``cls`` 的单例实例。
        """
        if cls not in cls._instances:
            with cls._lock:
                if cls not in cls._instances:
                    cls._instances[cls] = super().__call__(*args, **kwargs)
        return cls._instances[cls]
