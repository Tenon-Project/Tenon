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
    task_id = str(uuid.uuid4())
    barrier = Barrier(2)

    def reserve(owner: str) -> bool:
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
