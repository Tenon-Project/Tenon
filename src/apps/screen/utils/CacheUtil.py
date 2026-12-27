from django.core.cache import cache
from src.util.logger import Log


class CacheUtil:
    """大屏缓存访问封装，统一处理底层缓存异常与日志记录。"""

    __cache = None
    __logger = Log

    def __init__(self):
        """初始化缓存工具并绑定 Django 默认缓存后端。"""
        self.__cache = cache

    def set(self, key, value, timeout=None):
        """写入缓存键值对。

        Args:
            key: 缓存键。
            value: 缓存值。
            timeout: 过期时间（秒），``None`` 使用默认策略。
        """
        try:
            self.__cache.set(key, value, timeout)
        except Exception as e:
            self.__logger.warning(f"Error setting cache for Key='{key}': {e}")

    def get(self, key):
        """读取指定键的缓存值。

        Args:
            key: 缓存键。

        Returns:
            命中的缓存值；未命中或异常时返回 ``None``。
        """
        try:
            return self.__cache.get(key)
        except Exception as e:
            self.__logger.warning(f"Error getting cache for Key='{key}': {e}")
            return None

    def delete(self, key):
        """删除指定缓存键。

        Args:
            key: 缓存键。

        Returns:
            底层缓存的删除结果；发生异常时返回 ``False``。
        """
        try:
            result = self.__cache.delete(key)
            if result == 0:
                self.__logger.debug(f"Cache delete: Key='{key}' not found")
            return result
        except Exception as e:
            self.__logger.warning(f"Error deleting cache for Key='{key}': {e}")
            return False

    def set_many(self, mapping, timeout=None):
        """批量写入多个缓存键值对。

        Args:
            mapping: 待写入的键值映射。
            timeout: 过期时间（秒），``None`` 使用默认策略。
        """
        try:
            self.__cache.set_many(mapping, timeout)
        except Exception as e:
            self.__logger.warning(f"Error setting multiple caches: {e}")

    def get_many(self, keys):
        """批量读取多个缓存键。

        Args:
            keys: 待读取的缓存键集合。

        Returns:
            命中的键值映射；发生异常时返回空字典。
        """
        try:
            return self.__cache.get_many(keys)
        except Exception as e:
            self.__logger.warning(f"Error getting multiple caches: {e}")
            return {}

    def add(self, key, value, timeout=None):
        """仅当缓存键不存在时写入键值。

        Args:
            key: 缓存键。
            value: 缓存值。
            timeout: 过期时间（秒），``None`` 使用默认策略。
        """
        try:
            self.__cache.add(key, value, timeout)
        except Exception as e:
            self.__logger.warning(f"Error adding cache for Key='{key}': {e}")

    def incr(self, key, delta=1):
        """原子递增缓存数值，若底层 cache 不支持则回退到读改写。

        Args:
            key: 缓存键。
            delta: 递增步长，默认为 1。

        Returns:
            递增后的数值。

        Raises:
            ValueError: 回退模式下目标键不存在。
            Exception: 底层缓存执行递增失败时原样抛出。
        """
        try:
            return self.__cache.incr(key, delta)
        except (AttributeError, NotImplementedError):
            try:
                val = self.__cache.get(key)
                if val is None:
                    raise ValueError(f"Key '{key}' not found")
                new_val = val + delta
                self.__cache.set(key, new_val)
                return new_val
            except Exception as e:
                self.__logger.warning(f"Error incr cache for Key='{key}': {e}")
                raise
        except Exception as e:
            self.__logger.warning(f"Error incr cache for Key='{key}': {e}")
            raise

    def decr(self, key, delta=1):
        """原子递减缓存数值，若底层 cache 不支持则回退到读改写。

        Args:
            key: 缓存键。
            delta: 递减步长，默认为 1。

        Returns:
            递减后的数值。

        Raises:
            ValueError: 回退模式下目标键不存在。
            Exception: 底层缓存执行递减失败时原样抛出。
        """
        try:
            return self.__cache.decr(key, delta)
        except (AttributeError, NotImplementedError):
            try:
                val = self.__cache.get(key)
                if val is None:
                    raise ValueError(f"Key '{key}' not found")
                new_val = val - delta
                self.__cache.set(key, new_val)
                return new_val
            except Exception as e:
                self.__logger.warning(f"Error decr cache for Key='{key}': {e}")
                raise
        except Exception as e:
            self.__logger.warning(f"Error decr cache for Key='{key}': {e}")
            raise

    def clear(self):
        """清空当前缓存后端中的全部条目。"""
        try:
            self.__cache.clear()
        except Exception as e:
            self.__logger.warning(f"Error clearing cache: {e}")
