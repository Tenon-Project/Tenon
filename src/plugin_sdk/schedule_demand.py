from __future__ import annotations

import re
import time
import uuid

from .cache_namespace import CacheKey
from .runtime import get_context

NAMESPACE = "schedule_demand"
EPOCH_KEY = CacheKey({"scope": "wake"})
PROOF_KEY = CacheKey({"scope": "idle"})
MAX_IDLE_SECONDS = 5


def _valid_epoch(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{32}", value) is not None


def wake_schedule_demand() -> bool:
    try:
        cache = get_context().cache.namespace(NAMESPACE)
        cache.set(key=EPOCH_KEY, value=uuid.uuid4().hex, ttl_seconds=86400)
        cache.delete(key=PROOF_KEY)
        return True
    except Exception:
        return False


def begin_observation() -> str | None:
    try:
        cache = get_context().cache.namespace(NAMESPACE)
        cache.delete(key=PROOF_KEY)
        epoch = cache.get(key=EPOCH_KEY, default=None)
        if _valid_epoch(epoch):
            return epoch
        cache.set(key=EPOCH_KEY, value=uuid.uuid4().hex, ttl_seconds=86400)
    except Exception:
        return None
    return None


def record_verified_idle(epoch: str | None, *, job_id: str, index: str) -> bool:
    if not _valid_epoch(epoch):
        return False
    try:
        cache = get_context().cache.namespace(NAMESPACE)
        if cache.get(key=EPOCH_KEY, default=None) != epoch:
            return False
        cache.set(key=PROOF_KEY, value={
            "job": job_id, "index": index, "epoch": epoch, "verified_at_ms": int(time.time() * 1000),
        }, ttl_seconds=MAX_IDLE_SECONDS)
        return True
    except Exception:
        return False


def valid_idle_proof(proof, epoch, *, job_id: str, now_ms: int) -> bool:
    if not _valid_epoch(epoch) or type(proof) is not dict or set(proof) != {"job", "index", "epoch", "verified_at_ms"}:
        return False
    stamp = proof["verified_at_ms"]
    return (
        proof["job"] == job_id and type(proof["index"]) is str and proof["epoch"] == epoch
        and type(stamp) is int and 0 <= now_ms - stamp < MAX_IDLE_SECONDS * 1000
    )
