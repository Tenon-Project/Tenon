"""权限组预设模板聚合服务（支持 LP 通配符/否定节点表达式 + 目录展开预览）。"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import TypeAlias, TypedDict

from src.apps.core.contracts.modules import PermissionPresetSpec
from src.apps.core.modules.registry import default_module_registry
from src.apps.permission_manager.engine.matcher import (
    InvalidPermissionNodeError,
    expand_node_against_catalog,
    parse_signed_node,
)
from src.apps.permission_manager.models import PermissionCode
from src.apps.plugin.core.definitions import PluginDefinitionError, normalize_permission_name
from src.apps.plugin.models import Plugin

LocalizedText: TypeAlias = str | dict[str, str]
_PRESET_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


class PresetNodeEntry(TypedDict):
    node: str
    value: bool


class PermissionPresetPayload(TypedDict):
    key: str
    moduleId: str
    title: LocalizedText
    description: LocalizedText
    icon: str
    codes: list[str]
    nodes: list[PresetNodeEntry]
    source: str
    order: int


class _PermissionSnapshot(TypedDict):
    active_codes: set[str]
    risk_by_code: dict[str, str]


def list_permission_presets() -> list[PermissionPresetPayload]:
    snapshot = _load_permission_snapshot()
    presets = [_payload_from_spec(spec, snapshot) for spec in default_module_registry.permission_presets()]
    presets.extend(_payload_from_plugin_manifests(snapshot))
    return sorted(
        [preset for preset in presets if preset["codes"] or preset["nodes"]],
        key=lambda item: (item["order"], item["key"]),
    )


def _load_permission_snapshot() -> _PermissionSnapshot:
    active_codes: set[str] = set()
    risk_by_code: dict[str, str] = {}
    for code, risk_level in PermissionCode.objects.filter(active=True).values_list("code", "risk_level"):
        code_text = str(code)
        if code_text == "*":
            continue
        active_codes.add(code_text)
        risk_by_code[code_text] = str(risk_level or "")
    return {"active_codes": active_codes, "risk_by_code": risk_by_code}


def _parse_preset_nodes(raw_nodes: Sequence[str], *, allowed_prefix: str = "") -> list[PresetNodeEntry]:
    result: list[PresetNodeEntry] = []
    for raw in raw_nodes:
        try:
            node, val = parse_signed_node(raw)
        except InvalidPermissionNodeError:
            continue
        if allowed_prefix and not node.startswith(allowed_prefix):
            continue
        result.append({"node": node, "value": val})
    return result


def _expand_nodes(snapshot: _PermissionSnapshot, nodes: Sequence[PresetNodeEntry]) -> set[str]:
    allowed: set[str] = set()
    denied: set[str] = set()
    for entry in nodes:
        matched = expand_node_against_catalog(entry["node"], snapshot["active_codes"])
        if entry["value"]:
            allowed.update(matched)
        else:
            denied.update(matched)
    return allowed - denied


def _payload_from_spec(spec: PermissionPresetSpec, snapshot: _PermissionSnapshot) -> PermissionPresetPayload:
    nodes = _parse_preset_nodes(spec.nodes)
    codes = _resolve_codes(
        snapshot,
        permission_codes=spec.permission_codes,
        permission_prefixes=spec.permission_prefixes,
        risk_levels=spec.risk_levels,
        nodes=nodes,
    )
    if not nodes and codes:
        nodes = [{"node": code, "value": True} for code in codes]
    return {
        "key": spec.key,
        "moduleId": spec.module_id,
        "title": spec.label_key,
        "description": spec.description_key,
        "icon": spec.icon,
        "codes": codes,
        "nodes": nodes,
        "source": "core",
        "order": spec.order,
    }


def _resolve_codes(
    snapshot: _PermissionSnapshot,
    *,
    permission_codes: Sequence[str],
    permission_prefixes: Sequence[str],
    risk_levels: Sequence[str],
    nodes: Sequence[PresetNodeEntry] = (),
) -> list[str]:
    active_codes = snapshot["active_codes"]
    risk_by_code = snapshot["risk_by_code"]
    if nodes:
        return sorted(_expand_nodes(snapshot, nodes))
    selected = {code for code in permission_codes if code in active_codes}
    for prefix in permission_prefixes:
        selected.update(code for code in active_codes if code.startswith(prefix))
    if risk_levels:
        risk_set = {str(level) for level in risk_levels}
        selected.update(code for code in active_codes if risk_by_code.get(code) in risk_set)
    return sorted(selected)


def _payload_from_plugin_manifests(snapshot: _PermissionSnapshot) -> list[PermissionPresetPayload]:
    payloads: list[PermissionPresetPayload] = []
    plugins = Plugin.objects.filter(status="enabled", validation_status="valid").only("name", "manifest")
    for plugin in plugins:
        manifest = plugin.manifest if isinstance(plugin.manifest, Mapping) else {}
        raw_presets = manifest.get("permission_presets")
        if not isinstance(raw_presets, Sequence) or isinstance(raw_presets, str):
            continue
        for raw_preset in raw_presets:
            preset = _payload_from_plugin_preset(plugin.name, raw_preset, snapshot)
            if preset is not None:
                payloads.append(preset)
    return payloads


def _payload_from_plugin_preset(
    plugin_id: str,
    raw_preset: object,
    snapshot: _PermissionSnapshot,
) -> PermissionPresetPayload | None:
    if not isinstance(raw_preset, Mapping):
        return None
    raw_key = _string_value(raw_preset.get("key") or raw_preset.get("id"))
    if not raw_key:
        return None
    key = _normalize_plugin_preset_key(plugin_id, raw_key)
    if not key:
        return None
    plugin_prefix = f"plugin.{plugin_id}."
    raw_nodes = _normalize_plugin_preset_nodes(plugin_id, _string_sequence(raw_preset.get("nodes")))
    permission_codes = _normalize_plugin_permission_codes(
        plugin_id,
        _string_sequence(raw_preset.get("permissions") or raw_preset.get("permission_codes")),
    )
    permission_prefixes = _normalize_plugin_permission_prefixes(
        plugin_id,
        _string_sequence(raw_preset.get("permission_prefixes") or raw_preset.get("prefixes")),
    )
    risk_levels = _string_sequence(raw_preset.get("risk_levels"))
    if not raw_nodes and not permission_codes and not permission_prefixes and not risk_levels:
        return None

    scoped_snapshot: _PermissionSnapshot = {
        "active_codes": {code for code in snapshot["active_codes"] if code.startswith(plugin_prefix)},
        "risk_by_code": snapshot["risk_by_code"],
    }
    nodes = _parse_preset_nodes(raw_nodes, allowed_prefix=plugin_prefix)
    codes = _resolve_codes(
        scoped_snapshot,
        permission_codes=permission_codes,
        permission_prefixes=permission_prefixes,
        risk_levels=risk_levels,
        nodes=nodes,
    )
    if not nodes and codes:
        nodes = [{"node": code, "value": True} for code in codes]
    return {
        "key": key,
        "moduleId": f"plugin.{plugin_id}",
        "title": _localized_text(
            raw_preset.get("title_key") or raw_preset.get("label_key") or raw_preset.get("title") or raw_preset.get("label"),
            raw_key,
        ),
        "description": _localized_text(
            raw_preset.get("description_key") or raw_preset.get("description"),
            "",
        ),
        "icon": _string_value(raw_preset.get("icon")) or "mdi-puzzle-outline",
        "codes": codes,
        "nodes": nodes,
        "source": "plugin",
        "order": _int_value(raw_preset.get("order"), 100),
    }


def _normalize_plugin_preset_nodes(plugin_id: str, raw_nodes: Sequence[str]) -> tuple[str, ...]:
    prefix = f"plugin.{plugin_id}."
    normalized: list[str] = []
    for item in raw_nodes:
        neg = item.startswith("-")
        body = item[1:].strip() if neg else item.strip()
        if not body:
            continue
        if body.startswith("plugin."):
            if not body.startswith(prefix):
                continue
            full = body
        else:
            full = f"{prefix}{body}"
        normalized.append(f"-{full}" if neg else full)
    return tuple(normalized)


def _normalize_plugin_preset_key(plugin_id: str, key: str) -> str:
    normalized = key.strip()
    if not normalized:
        return ""
    prefix = f"plugin.{plugin_id}."
    if normalized.startswith("plugin."):
        if not normalized.startswith(prefix):
            return ""
        full_key = normalized
    else:
        full_key = f"{prefix}{normalized}"
    return full_key if _PRESET_KEY_RE.fullmatch(full_key) else ""


def _normalize_plugin_permission_codes(plugin_id: str, permissions: Sequence[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    for permission in permissions:
        try:
            normalized.append(normalize_permission_name(plugin_id, permission))
        except PluginDefinitionError:
            continue
    return tuple(normalized)


def _normalize_plugin_permission_prefixes(plugin_id: str, prefixes: Sequence[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    namespace = f"plugin.{plugin_id}."
    for prefix in prefixes:
        value = prefix.strip()
        if not value:
            continue
        if value.startswith("plugin."):
            if value.startswith(namespace):
                normalized.append(value)
        else:
            normalized.append(f"{namespace}{value}")
    return tuple(normalized)


def _localized_text(value: object, fallback: str) -> LocalizedText:
    if isinstance(value, str) and value.strip():
        return value.strip()
    if isinstance(value, Mapping):
        result: dict[str, str] = {}
        for key, text in value.items():
            if isinstance(key, str) and isinstance(text, str) and text.strip():
                result[key] = text.strip()
        if result:
            return result
    return fallback


def _string_sequence(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value.strip(),) if value.strip() else ()
    if not isinstance(value, Sequence):
        return ()
    return tuple(item.strip() for item in value if isinstance(item, str) and item.strip())


def _string_value(value: object) -> str:
    return value.strip() if isinstance(value, str) and value.strip() else ""


def _int_value(value: object, default: int) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value)
    return default
