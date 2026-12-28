"""worker 结果预约键的并发唯一胜出测试。"""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import uuid

from django.test import override_settings

from src.apps.workers.task_queue import TaskQueue


LOCMEM_CACHE = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "worker-result-reservation-tests",
    }
}


@override_settings(CACHES=LOCMEM_CACHE)
def test_worker_result_reservation_has_one_winner_under_concurrency():
    """并发预约同一任务结果时只有一个调用方胜出，结果不被覆盖。"""
    task_id = str(uuid.uuid4())
    barrier = Barrier(2)

    def reserve(owner: str) -> bool:
        """两线程同步起跑后各自尝试预约，返回是否成功。"""
        barrier.wait(timeout=2)
        return TaskQueue.reserve_result(
            task_id,
            {"status": "queued", "scope": {"owner": owner}},
            ttl=300,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(reserve, ("first", "second")))

    assert sorted(results) == [False, True]
    stored = TaskQueue.get_result(task_id)
    assert stored is not None
    assert stored["scope"]["owner"] in {"first", "second"}
