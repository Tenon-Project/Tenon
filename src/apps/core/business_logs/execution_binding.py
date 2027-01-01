"""Immutable bindings for the bundled execution log provider."""
from dataclasses import dataclass, fields
import json
import re
from pathlib import Path
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class ExecutionLogBinding:
    owner: str
    process_runner: str
    container_runner: str
    resource: str
    permission: str
    namespace: str
    publisher: str
    outbox_worker: str
    metrics_worker: str
    archive_worker: str
    observe_worker: str
    job: str
    attempt: str
    chunk: str
    cursor: str
    receipt: str
    batch: str
    outbox: str
    membership: str
    project: str
    experiment: str
    commit_frame: str
    commit_batch: str
    commit_gap: str
    store: str
    prepare: str
    finish: str
    cleanup: str
    intent: str
    committed: str
    gap: str
    remove: str
    deleted: str
    history: str
    context: str
    export: str
    create: str
    events: str
    cancel: str
    path: str
    frame_prefix: str
    gap_prefix: str
    stage_prefix: str
    execution_prefix: str
    legacy_chunk: str
    legacy_parts: str
    salt: str
    state_changed: str
    cleanup_completed: str
    cleanup_failed: str


def load_binding(root: Path) -> ExecutionLogBinding | None:
    root = root.resolve()
    candidates = [p for pattern in ("*/execution_logs.json", "*/*/execution_logs.json")
                  for p in root.glob(pattern) if (p.parent / "plugin.yaml").is_file()]
    if not candidates:
        return None
    if len(candidates) != 1:
        raise ValueError("ambiguous execution log provider")
    path = candidates[0]
    if path.resolve() != path or path.stat().st_size > 16384:
        raise ValueError("invalid execution log declaration")
    values = json.loads(path.read_text(encoding="utf-8"))
    if (type(values) is not dict or set(values) != {f.name for f in fields(ExecutionLogBinding)}
            or any(type(v) is not str or not v.strip() or len(v) > 160 for v in values.values())):
        raise ValueError("invalid execution log binding")
    spec = ExecutionLogBinding(**values)
    if (spec.owner != path.parent.name or not spec.permission.startswith(f"plugin.{spec.owner}.")
            or not all(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", identity)
                       for identity in (spec.owner, spec.process_runner, spec.container_runner))
            or not re.fullmatch(r"[a-z0-9_-]+/<uuid:job_id>/[a-z0-9_-]+", spec.path)
            or len({spec.owner, spec.process_runner, spec.container_runner}) != 3
            or len({spec.history, spec.export, spec.context, spec.create, spec.events, spec.cancel}) != 6
            or spec.path.count("<uuid:job_id>") != 1 or ".." in spec.path):
        raise ValueError("invalid execution log identity")
    return spec


BINDING = load_binding(Path(__file__).resolve().parents[3] / "plugins")
OWNER = BINDING.owner if BINDING else None
RUNNERS = MappingProxyType({
    BINDING.process_runner: "venv",
    BINDING.container_runner: "docker",
} if BINDING else {})
FRAME_ACTIONS = frozenset(f"plugin:{runner}:output_frame" for runner in RUNNERS)


def is_gap_runner(plugin_id: str) -> bool:
    return BINDING is not None and plugin_id == BINDING.process_runner


def is_event_path(plugin_id: str, path: str) -> bool:
    if BINDING is None or plugin_id != OWNER:
        return False
    pattern = re.escape(BINDING.path).replace(
        "<uuid:job_id>", "[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
    )
    return re.fullmatch(pattern + "/searches/[0-9a-f]{32}/events", path) is not None
