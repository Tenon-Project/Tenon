"""Panel-side handler for ``panel:per_proc_gpu_batch``。

Per AGENTS.md: no long IO in the WS receive path. This handler validates the
batch structure, then enqueues a ``telemetry:ingest_per_process_gpu`` worker
task. Actual TDengine writes happen in the worker.

CRITICAL: each sample MUST carry ``process_start_time_ns`` (PID-reuse
defense). Samples missing this field are dropped at validation; we never write
to ``st_node_accelerator_process`` without a full tag composite.
"""
from __future__ import annotations

from src.apps.workers.task_queue import TaskQueue
from src.util.logger import Log


MAX_BATCH_SIZE = 10000
_REQUIRED_SAMPLE_FIELDS = (
    "ts",
    "accelerator_id",
    "pid",
    "container_id",
    "process_start_time_ns",
)
_ALLOWED_SAMPLE_FIELDS = frozenset(_REQUIRED_SAMPLE_FIELDS) | frozenset({
    "gpu_mem_used_bytes",
    "sm_util_pct",
    "enc_util_pct",
    "dec_util_pct",
    "job_id_hint",
})


def _validate_sample(sample: dict, node_uuid: str) -> dict | None:
    if not isinstance(sample, dict):
        return None
    extra = set(sample.keys()) - _ALLOWED_SAMPLE_FIELDS
    if extra:
        Log.warning(
            f"panel:per_proc_gpu_batch sample contains unknown fields {sorted(extra)}; rejecting sample"
        )
        return None
    for field in _REQUIRED_SAMPLE_FIELDS:
        if field not in sample:
            Log.warning(
                f"panel:per_proc_gpu_batch sample missing required field {field!r}; rejecting"
            )
            return None
    try:
        pid = int(sample.get("pid"))
        process_start_time_ns = int(sample.get("process_start_time_ns"))
        ts = int(sample.get("ts"))
    except (TypeError, ValueError):
        return None
    if pid <= 0 or process_start_time_ns <= 0 or ts <= 0:
        return None
    accelerator_id = str(sample.get("accelerator_id") or "").strip()
    if not accelerator_id:
        return None
    container_id = str(sample.get("container_id") or "host").strip() or "host"
    return {
        "node_uuid": node_uuid,
        "accelerator_id": accelerator_id[:80],
        "pid": pid,
        "container_id": container_id[:64],
        "process_start_time_ns": process_start_time_ns,
        "ts": ts,
        "gpu_mem_used_bytes": int(sample.get("gpu_mem_used_bytes") or 0),
        "sm_util_pct": float(sample.get("sm_util_pct") or 0.0),
        "enc_util_pct": float(sample.get("enc_util_pct") or 0.0),
        "dec_util_pct": float(sample.get("dec_util_pct") or 0.0),
        "job_id_hint": str(sample.get("job_id_hint") or "")[:64],
    }


async def per_proc_gpu_batch(consumer, data: dict) -> None:
    if not isinstance(data, dict):
        Log.warning("panel:per_proc_gpu_batch: data not a dict")
        return
    try:
        node_uuid = str(consumer._node_client__node_uuid or "")
    except AttributeError:
        Log.warning("panel:per_proc_gpu_batch: node uuid not available on consumer")
        return
    if not node_uuid:
        Log.warning("panel:per_proc_gpu_batch: node uuid empty on consumer")
        return
    samples = data.get("samples")
    if not isinstance(samples, list):
        Log.warning("panel:per_proc_gpu_batch: samples must be a list")
        return
    if len(samples) > MAX_BATCH_SIZE:
        Log.warning(
            f"panel:per_proc_gpu_batch: batch size {len(samples)} exceeds limit {MAX_BATCH_SIZE}; truncating"
        )
        samples = samples[:MAX_BATCH_SIZE]

    validated = []
    for sample in samples:
        valid = _validate_sample(sample, node_uuid)
        if valid is not None:
            validated.append(valid)

    if not validated:
        Log.debug(f"panel:per_proc_gpu_batch from {node_uuid}: no valid samples after validation")
        return

    try:
        TaskQueue.enqueue(
            queue="default",
            task_type="telemetry:ingest_per_process_gpu",
            payload={"node_uuid": node_uuid, "samples": validated},
        )
    except Exception as exc:
        Log.warning(f"panel:per_proc_gpu_batch from {node_uuid} enqueue failed（将随下一批次重试）: {type(exc).__name__}: {exc}")
