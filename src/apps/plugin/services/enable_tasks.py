"""插件启用异步任务服务：后台执行启用动作并在缓存中保存结果。"""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from threading import BoundedSemaphore
from uuid import uuid4

from django.core.cache import cache
from django.db import connections
from rest_framework.response import Response

from src.util.cache_keys import CACHE_PREFIX_PLUGIN_ENABLE, CACHE_TTL_PLUGIN_ENABLE
from src.util.response_serializers import api_error, api_success, api_fail

_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="plugin-enable")
_slots = BoundedSemaphore(2)


def _key(user_id, plugin_id, task_id):
    """构造启用任务结果的缓存键（用户与插件做哈希折叠）。"""
    scope = sha256(f"{user_id}:{plugin_id}".encode()).hexdigest()
    return f"{CACHE_PREFIX_PLUGIN_ENABLE}{scope}:{task_id}"


def _pending(task_id):
    """构造 202 任务进行中响应。"""
    return api_success(data={"task_id": str(task_id), "pending": True}, http_status=202)


def result(user_id, plugin_id, task_id):
    """查询启用任务结果：不存在返回 404，进行中返回 202，否则回放响应。

    Args:
        user_id: 提交任务的用户 ID。
        plugin_id: 目标插件 ID。
        task_id: 任务 ID。

    Returns:
        任务结果的 DRF Response。
    """
    record = cache.get(_key(user_id, plugin_id, task_id))
    if not record or not user_id:
        return api_error("任务不存在或已过期，请刷新插件状态", http_status=404)
    if record.get("pending"):
        return _pending(task_id)
    return Response(record["body"], status=record["status"])


def _run(key, lock, task_id, action, args):
    """后台线程内执行启用动作：写结果缓存、释放并发槽与去重锁。"""
    try:
        try:
            response = action(*args)
        except Exception:
            response = api_fail("启用失败，请检查插件日志")
        cache.set(key, {"status": response.status_code, "body": response.data}, CACHE_TTL_PLUGIN_ENABLE)
    finally:
        _slots.release()
        connections.close_all()
        if cache.get(lock) == task_id:
            cache.delete(lock)


def submit(user_id, plugin_id, sandbox, dependencies, action):
    """提交插件启用异步任务：去重、限并发并立即返回 202。

    Args:
        user_id: 提交任务的用户 ID，为空时拒绝。
        plugin_id: 目标插件 ID。
        sandbox: 是否启用沙箱模式。
        dependencies: 是否安装依赖。
        action: 实际执行启用的可调用对象。

    Returns:
        202 进行中响应，或 401/409/429/503 拒绝响应。
    """
    if not user_id:
        return api_error("需要登录", http_status=401)
    lock = _key(user_id, plugin_id, f"active:{int(sandbox)}:{int(dependencies)}")
    task_id = str(uuid4())
    key = _key(user_id, plugin_id, task_id)
    cache.set(key, {"pending": True}, CACHE_TTL_PLUGIN_ENABLE)
    if not cache.add(lock, task_id, CACHE_TTL_PLUGIN_ENABLE):
        cache.delete(key)
        existing = cache.get(lock)
        if existing:
            return _pending(existing)
        return api_error("任务状态已更新，请刷新", http_status=409)
    if not _slots.acquire(blocking=False):
        cache.delete_many([key, lock])
        return api_error("已有多个插件正在启用，请稍后重试", http_status=429)
    try:
        _executor.submit(_run, key, lock, task_id, action, (user_id, plugin_id, sandbox, dependencies))
    except RuntimeError:
        _slots.release()
        cache.delete_many([key, lock])
        return api_error("插件服务暂不可用", http_status=503)
    return _pending(task_id)
