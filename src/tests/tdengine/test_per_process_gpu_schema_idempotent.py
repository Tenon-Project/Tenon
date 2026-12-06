"""TDengine schema for st_node_accelerator_process is idempotent.

Asserts:
- Super table is registered in _STABLE_DEFINITIONS with the tag composite that
  defends against PID reuse (process_start_time_ns must be present).
- get_known_super_tables() exposes the new super table for manifest allowlists.
- Subtable name helper produces deterministic, safe identifiers.
"""
from __future__ import annotations

from src.apps.tdengine import schema as td_schema


def test_super_table_registered_with_required_columns_and_tags():
    defn = td_schema.get_stable_definition("st_node_accelerator_process")
    assert defn is not None
    sql = defn["sql"]
    # Critical: columns the worker writes
    for column in (
        "gpu_mem_used_bytes",
        "sm_util_pct",
        "enc_util_pct",
        "dec_util_pct",
        "job_id_hint",
    ):
        assert column in sql, f"super table missing column {column}"
    # Critical: tag composite with process_start_time_ns (PID-reuse defence)
    for tag in (
        "node_uuid",
        "accelerator_id",
        "pid",
        "container_id",
        "process_start_time_ns",
    ):
        assert tag in defn["tag_template"], f"tag composite missing {tag}"
    # High-cardinality table -> short KEEP
    assert "KEEP 7d" in sql, "expected KEEP 7d retention"


def test_known_super_tables_includes_per_process_gpu():
    assert "st_node_accelerator_process" in td_schema.get_known_super_tables()


def test_per_process_gpu_subtable_name_is_deterministic_and_safe():
    name1 = td_schema.per_process_gpu_subtable_name(
        node_uuid="11111111-2222-3333-4444-555555555555",
        accelerator_id="GPU-abc:def",
        pid=12345,
        process_start_time_ns=900_000_000_000_000,
    )
    name2 = td_schema.per_process_gpu_subtable_name(
        node_uuid="11111111-2222-3333-4444-555555555555",
        accelerator_id="GPU-abc:def",
        pid=12345,
        process_start_time_ns=900_000_000_000_000,
    )
    assert name1 == name2
    # TDengine identifiers must be alphanumeric/underscore
    assert all(c.isalnum() or c == "_" for c in name1)
    # PID-reuse defence: same pid different starttime -> different subtable
    name3 = td_schema.per_process_gpu_subtable_name(
        node_uuid="11111111-2222-3333-4444-555555555555",
        accelerator_id="GPU-abc:def",
        pid=12345,
        process_start_time_ns=900_000_000_000_001,
    )
    assert name1 != name3
