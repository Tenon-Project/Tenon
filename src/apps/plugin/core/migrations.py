"""插件动态模型迁移生成：比对前后模型状态快照，按需生成插件迁移文件。"""

import ast
import os
import re
import time
from pathlib import Path


MIGRATION_DIR_NAME = "plugin_migrations"
MIGRATION_FILE_RE = re.compile(r"^(\d{4})_[A-Za-z0-9_]+\.py$")


def _safe_model_state(definitions: list[dict[str, object]]) -> list[dict[str, object]]:
    """复制插件模型定义，生成可稳定比较的迁移状态。

    字段级 ``renamed_from`` 与模型级 ``renamed_from`` 必须一起保留：迁移生成
    与状态比对都依赖它们区分“改名”与“删旧建新”。未声明 ``renamed_from``
    的模型不写入该键，保持与历史迁移快照逐字节可比的形状。

    Args:
        definitions: 模型声明列表。

    Returns:
        按键稳定排序、可安全比较的状态快照。
    """
    state: list[dict[str, object]] = []
    for definition in definitions:
        item = dict(definition)
        item["fields"] = dict(item.get("fields") or {})
        item["foreign_keys"] = dict(item.get("foreign_keys") or {})
        item["indexes"] = list(item.get("indexes") or [])
        item["constraints"] = list(item.get("constraints") or [])
        item["unique_together"] = list(item.get("unique_together") or [])
        renamed_from = item.get("renamed_from")
        if isinstance(renamed_from, dict):
            item["renamed_from"] = dict(renamed_from)
        else:
            item.pop("renamed_from", None)
        state.append(item)
    return sorted(state, key=lambda model: str(model.get("name") or ""))


def _state_by_name(state: list[dict[str, object]]) -> dict[str, dict[str, object]]:
    """按模型名索引迁移状态。"""
    return {
        str(item.get("name") or ""): item
        for item in state
        if str(item.get("name") or "")
    }


def _field_state(model: dict[str, object]) -> dict[str, object]:
    """合并普通字段和外键字段，便于生成字段级变更操作。"""
    fields = dict(model.get("fields") or {})
    for name, definition in dict(model.get("foreign_keys") or {}).items():
        fields[str(name)] = {"type": "foreign_key", **dict(definition or {})}
    return fields


def build_model_migration_operations(
    previous_state: list[dict[str, object]],
    next_state: list[dict[str, object]],
) -> list[dict[str, object]]:
    """根据前后模型状态生成类 Django 的插件迁移操作列表。

    声明了 ``renamed_from`` 的模型按改名处理，不再记为删除旧模型并新建模型；
    否则迁移记录会把一次原地改名描述成数据丢失风险最高的那种变更。

    Args:
        previous_state: 上一版迁移文件中的模型状态快照。
        next_state: 当前代码声明的模型状态。

    Returns:
        有序的迁移操作列表。
    """
    operations: list[dict[str, object]] = []
    previous_models = _state_by_name(previous_state)
    next_models = _state_by_name(next_state)
    renamed_targets = _renamed_model_map(previous_models, next_models)
    renamed_fields = _renamed_field_map(previous_models, next_models)

    created = next_models.keys() - previous_models.keys() - set(renamed_targets)
    deleted = previous_models.keys() - next_models.keys() - set(renamed_targets.values())

    for model_name in sorted(renamed_targets):
        previous_name = renamed_targets[model_name]
        operations.append({
            "operation": "rename_model",
            "model": model_name,
            "from": previous_name,
        })
    for model_name in sorted(created):
        operations.append({"operation": "create_model", "model": model_name})
    for model_name in sorted(deleted):
        operations.append({"operation": "delete_model", "model": model_name})

    for model_name in sorted((previous_models.keys() & next_models.keys()) - set(renamed_targets)):
        previous_fields = _field_state(previous_models[model_name])
        next_fields = _field_state(next_models[model_name])
        field_renames = renamed_fields.get(model_name, {})
        for new_field, old_field in sorted(field_renames.items()):
            operations.append({
                "operation": "rename_field",
                "model": model_name,
                "field": new_field,
                "from": old_field,
            })
        for field_name in sorted(next_fields.keys() - previous_fields.keys() - set(field_renames)):
            operations.append({"operation": "add_field", "model": model_name, "field": field_name})
        for field_name in sorted(previous_fields.keys() - next_fields.keys() - set(field_renames.values())):
            operations.append({"operation": "remove_field", "model": model_name, "field": field_name})
        for field_name in sorted(previous_fields.keys() & next_fields.keys()):
            if previous_fields[field_name] != next_fields[field_name]:
                operations.append({"operation": "alter_field", "model": model_name, "field": field_name})
        if dict(previous_models[model_name]).get("indexes") != dict(next_models[model_name]).get("indexes"):
            operations.append({"operation": "alter_indexes", "model": model_name})
        if (
            dict(previous_models[model_name]).get("constraints")
            != dict(next_models[model_name]).get("constraints")
            or dict(previous_models[model_name]).get("unique_together")
            != dict(next_models[model_name]).get("unique_together")
        ):
            operations.append({"operation": "alter_constraints", "model": model_name})
    return operations


def _renamed_model_map(
    previous_models: dict[str, dict[str, object]],
    next_models: dict[str, dict[str, object]],
) -> dict[str, str]:
    """返回新模型名到旧模型名的重命名映射。

    改名是一次性事件：只有旧名仍存在于上一版快照、且新名尚未出现时才记一次。
    否则同一份声明每轮生成都会再产出一条 ``rename_model``，迁移永不收敛，且
    该模型会被永久排除在字段 diff 之外。

    Args:
        previous_models: 按模型名索引的上一版状态。
        next_models: 按模型名索引的当前状态。

    Returns:
        只包含本轮确实发生了改名的条目。
    """
    mapping: dict[str, str] = {}
    for model_name, model in next_models.items():
        renamed_from = model.get("renamed_from")
        if not isinstance(renamed_from, dict):
            continue
        old_name = str(renamed_from.get("name") or "")
        if not old_name or old_name == model_name:
            continue
        if old_name not in previous_models or model_name in previous_models:
            continue
        mapping[model_name] = old_name
    return mapping


def _renamed_field_map(
    previous_models: dict[str, dict[str, object]],
    next_models: dict[str, dict[str, object]],
) -> dict[str, dict[str, str]]:
    """返回每个模型中新字段名到旧字段名的重命名映射。

    Args:
        previous_models: 按模型名索引的历史状态。
        next_models: 按模型名索引的当前状态。

    Returns:
        以模型名为键的重命名字典，仅包含确实发生改名的字段。
    """
    mapping: dict[str, dict[str, str]] = {}
    for model_name in previous_models.keys() & next_models.keys():
        previous_fields = _field_state(previous_models[model_name])
        next_fields = _field_state(next_models[model_name])
        renames: dict[str, str] = {}
        for field_name, definition in next_fields.items():
            if not isinstance(definition, dict):
                continue
            old_field = str(definition.get("renamed_from") or "")
            if old_field and old_field != field_name and old_field in previous_fields:
                renames[field_name] = old_field
        if renames:
            mapping[model_name] = renames
    return mapping


def _migration_dir(plugin_dir: str | os.PathLike[str]) -> Path:
    """返回插件迁移文件目录。"""
    return Path(plugin_dir) / "backend" / MIGRATION_DIR_NAME


def _migration_files(plugin_dir: str | os.PathLike[str]) -> list[Path]:
    """列出插件已有的自动迁移文件。"""
    directory = _migration_dir(plugin_dir)
    if not directory.is_dir():
        return []
    return sorted(
        path
        for path in directory.iterdir()
        if path.is_file() and MIGRATION_FILE_RE.match(path.name)
    )


def _read_model_state(path: Path) -> list[dict[str, object]]:
    """从插件迁移文件读取最终模型状态。"""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except OSError:
        return []
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(target, ast.Name) and target.id == "PLUGIN_MODEL_STATE" for target in node.targets):
            continue
        value = ast.literal_eval(node.value)
        if isinstance(value, list):
            return _safe_model_state([dict(item) for item in value if isinstance(item, dict)])
    return []


def latest_model_state(plugin_dir: str | os.PathLike[str]) -> list[dict[str, object]]:
    """读取插件最新迁移文件中的模型状态。"""
    files = _migration_files(plugin_dir)
    if not files:
        return []
    return _read_model_state(files[-1])


def _next_migration_number(plugin_dir: str | os.PathLike[str]) -> int:
    """计算下一个插件迁移序号。"""
    files = _migration_files(plugin_dir)
    if not files:
        return 1
    match = MIGRATION_FILE_RE.match(files[-1].name)
    if not match:
        return len(files) + 1
    return int(match.group(1)) + 1


def generate_plugin_model_migration(
    plugin_id: str,
    plugin_dir: str | os.PathLike[str],
    definitions: list[dict[str, object]],
) -> str:
    """在插件目录中按需生成类 Django 的动态模型迁移文件。"""
    next_state = _safe_model_state(definitions)
    previous_state = latest_model_state(plugin_dir)
    operations = build_model_migration_operations(previous_state, next_state)
    if not operations:
        return ""

    directory = _migration_dir(plugin_dir)
    directory.mkdir(parents=True, exist_ok=True)
    init_file = directory / "__init__.py"
    if not init_file.exists():
        init_file.write_text("", encoding="utf-8")

    number = _next_migration_number(plugin_dir)
    filename = f"{number:04d}_auto_{time.strftime('%Y%m%d_%H%M%S')}.py"
    path = directory / filename
    previous_name = _migration_files(plugin_dir)[-1].stem if _migration_files(plugin_dir) else ""
    content = (
        "# Auto-generated by Tenon plugin migration generator.\n"
        f"PLUGIN_ID = {plugin_id!r}\n"
        f"DEPENDENCIES = {[previous_name] if previous_name else []!r}\n"
        f"OPERATIONS = {operations!r}\n"
        f"PLUGIN_MODEL_STATE = {next_state!r}\n"
    )
    path.write_text(content, encoding="utf-8")
    return str(path)
