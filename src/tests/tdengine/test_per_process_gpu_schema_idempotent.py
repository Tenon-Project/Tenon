"""校验 st_node_accelerator_process 的 TDengine schema 定义幂等。

断言内容：
- 超级表已在 _STABLE_DEFINITIONS 中注册，且 tag 组合包含防止 PID 复用的
  process_start_time_ns 字段。
- get_known_super_tables() 对外暴露该超级表，供 manifest 白名单使用。
- 子表名生成器产出确定且安全的标识符。
"""
from __future__ import annotations

from src.apps.tdengine import schema as td_schema


def test_super_table_registered_with_required_columns_and_tags():
    """超级表必须注册齐全的列与 tag 组合，并采用短保留期。"""
    defn = td_schema.get_stable_definition("st_node_accelerator_process")
    assert defn is not None
    sql = defn["sql"]
    # 关键列：worker 实际写入的字段
    for column in (
        "gpu_mem_used_bytes",
        "sm_util_pct",
        "enc_util_pct",
        "dec_util_pct",
        "job_id_hint",
    ):
        assert column in sql, f"super table missing column {column}"
    # 关键约束：tag 组合必须包含 process_start_time_ns（防 PID 复用）
    for tag in (
        "node_uuid",
        "accelerator_id",
        "pid",
        "container_id",
        "process_start_time_ns",
    ):
        assert tag in defn["tag_template"], f"tag composite missing {tag}"
    # 高基数表 → 使用较短的 KEEP 保留期
    assert "KEEP 7d" in sql, "expected KEEP 7d retention"


def test_known_super_tables_includes_per_process_gpu():
    """已知超级表清单必须包含按进程粒度的 GPU 采样表。"""
    assert "st_node_accelerator_process" in td_schema.get_known_super_tables()


def test_per_process_gpu_subtable_name_is_deterministic_and_safe():
    """子表名必须确定、字符合法，并能区分 PID 复用场景。"""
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
    # TDengine 标识符只能由字母、数字与下划线组成
    assert all(c.isalnum() or c == "_" for c in name1)
    # 防 PID 复用：相同 pid 但启动时间不同 → 子表名不同
    name3 = td_schema.per_process_gpu_subtable_name(
        node_uuid="11111111-2222-3333-4444-555555555555",
        accelerator_id="GPU-abc:def",
        pid=12345,
        process_start_time_ns=900_000_000_000_001,
    )
    assert name1 != name3
