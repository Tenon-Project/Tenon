from django.core.cache import cache
from src.util.logger import Log


class CacheUtil:
    __cache = None
    __logger = Log

    def __init__(self):
        self.__cache = cache

    def set(self, key, value, timeout=None):
        try:
            self.__cache.set(key, value, timeout)
        except Exception as e:
            self.__logger.warning(f"Error setting cache for Key='{key}': {e}")

    def get(self, key):
        try:
            return self.__cache.get(key)
        except Exception as e:
            self.__logger.warning(f"Error getting cache for Key='{key}': {e}")
            return None

    def delete(self, key):
        try:
            result = self.__cache.delete(key)
            if result == 0:
                self.__logger.debug(f"Cache delete: Key='{key}' not found")
            return result
        except Exception as e:
            self.__logger.warning(f"Error deleting cache for Key='{key}': {e}")
            return False

    def set_many(self, mapping, timeout=None):
        try:
            self.__cache.set_many(mapping, timeout)
        except Exception as e:
            self.__logger.warning(f"Error setting multiple caches: {e}")

    def get_many(self, keys):
        try:
            return self.__cache.get_many(keys)
        except Exception as e:
            self.__logger.warning(f"Error getting multiple caches: {e}")
            return {}

    def add(self, key, value, timeout=None):
        try:
            self.__cache.add(key, value, timeout)
        except Exception as e:
            self.__logger.warning(f"Error adding cache for Key='{key}': {e}")

    def incr(self, key, delta=1):
        """原子递增，若底层 cache 不支持则 fallback 到 get→计算→set"""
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
        """原子递减，若底层 cache 不支持则 fallback 到 get→计算→set"""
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
        try:
            self.__cache.clear()
        except Exception as e:
            self.__logger.warning(f"Error clearing cache: {e}")
