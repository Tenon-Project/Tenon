"""主页面插槽贡献注册表 HostPageSlotPort。

固定保留 slot_id 列表（白名单）。插件只能向已定义的 slot 注入贡献。
本模块只提供进程内的可冻结注册表与 DTO，不做权限检查、HTTP 处理或前端加载，
那些职责放在 apps/plugin/api/plugin_api.py 的 list_host_slot_contributions 中。
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from threading import RLock
from types import MappingProxyType
from typing import Dict, List, Optional, Tuple

from src.apps.plugin.core.registry import normalize_frontend_entry_file


@dataclass(frozen=True)
class SlotSpec:
    """保留 slot 的规格说明 — 不可变。

    props_keys 描述宿主页面挂载 <HostSlot/> 时承诺传入的关键 prop 名称，
    供前端 IDE 与开发者作为契约提示；后端不强制 props 的具体形状。
    """
    slot_id: str
    props_keys: Tuple[str, ...] = ()
    description: str = ""


# 保留 slot 白名单 — 唯一可注入的 slot_id 集合（冻结）。
RESERVED_SLOTS: MappingProxyType = MappingProxyType({
    "settings.workspace-runtime.environment-images": SlotSpec(
        slot_id="settings.workspace-runtime.environment-images",
        props_keys=("embedded", "registerCanLeave"),
        description="工作区运行环境的镜像管理分区",
    ),
    "node.detail.tabs": SlotSpec(
        slot_id="node.detail.tabs",
        props_keys=("node",),
        description="节点详情页底部 Tab 区域",
    ),
    "dashboard.sections": SlotSpec(
        slot_id="dashboard.sections",
        props_keys=(),
        description="仪表盘自定义 Section 区域",
    ),
    "group.detail.tabs": SlotSpec(
        slot_id="group.detail.tabs",
        props_keys=("group",),
        description="集群详情页 Tab 区域",
    ),
    "user.profile.tabs": SlotSpec(
        slot_id="user.profile.tabs",
        props_keys=("user",),
        description="用户个人资料页 Tab 区域",
    ),
})


def is_reserved_slot_id(slot_id: str) -> bool:
    """判断 slot_id 是否在保留白名单内。"""
    return slot_id in RESERVED_SLOTS


def reserved_slot_ids() -> Tuple[str, ...]:
    """返回全部保留 slot_id 的元组。"""
    return tuple(RESERVED_SLOTS.keys())


def _unfreeze(value):
    """递归解冻 MappingProxyType/dict/tuple，返回可变的普通容器。"""
    if isinstance(value, MappingProxyType):
        return {key: _unfreeze(item) for key, item in value.items()}
    if isinstance(value, dict):
        return {key: _unfreeze(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_unfreeze(item) for item in value]
    if isinstance(value, list):
        return [_unfreeze(item) for item in value]
    return value


@dataclass(frozen=True)
class ContributionDTO:
    """一条插槽贡献的规范化不可变 DTO。"""

    plugin_id: str
    slot_id: str
    component_path: str
    required_permissions: Tuple[str, ...]
    props_schema: MappingProxyType
    slot_priority: int

    def to_public_dict(self) -> Dict:
        """转换为可公开返回的字典（props_schema 解冻为普通 dict）。"""
        return {
            "plugin_id": self.plugin_id,
            "slot_id": self.slot_id,
            "component_path": self.component_path,
            "required_permissions": list(self.required_permissions),
            "props_schema": _unfreeze(self.props_schema),
            "slot_priority": self.slot_priority,
        }


class InvalidHostSlotContribution(ValueError):
    """清单（manifest）的 host_slots 条目非法。"""


def _freeze_props_schema(value) -> MappingProxyType:
    """递归冻结 dict，确保 DTO 不可变。"""
    if value is None:
        return MappingProxyType({})
    if not isinstance(value, dict):
        raise InvalidHostSlotContribution("props_schema 必须是对象 (JSON Schema)")
    frozen: Dict = {}
    for key, item in value.items():
        if isinstance(item, dict):
            frozen[key] = _freeze_props_schema(item)
        elif isinstance(item, list):
            frozen[key] = tuple(
                _freeze_props_schema(sub) if isinstance(sub, dict) else sub
                for sub in item
            )
        else:
            frozen[key] = item
    return MappingProxyType(frozen)


def normalize_host_slot_entry(plugin_id: str, entry) -> ContributionDTO:
    """校验并规范化 manifest 中单个 host_slots 条目，返回冻结 DTO。

    - slot_id 必须在 RESERVED_SLOTS 白名单内
    - component_path 必须是合法的前端文件路径（沿用插件 frontend 校验规则）
    - required_permissions 必须为字符串数组
    - props_schema 必须为对象 (JSON Schema)
    - slot_priority 必须为整数
    """
    if not isinstance(entry, dict):
        raise InvalidHostSlotContribution(f"host_slots 条目必须是对象: {entry!r}")
    slot_id = str(entry.get("slot_id") or "").strip()
    if not slot_id:
        raise InvalidHostSlotContribution("host_slots 条目缺少 slot_id")
    if not is_reserved_slot_id(slot_id):
        raise InvalidHostSlotContribution(
            f"未知的 slot_id: {slot_id}; 允许的 slot_id: {', '.join(reserved_slot_ids())}"
        )

    component_path_raw = str(entry.get("component_path") or "").strip()
    if not component_path_raw:
        raise InvalidHostSlotContribution(
            f"host_slots[{slot_id}] 缺少 component_path"
        )
    try:
        component_path = normalize_frontend_entry_file(component_path_raw)
    except ValueError as exc:
        raise InvalidHostSlotContribution(
            f"host_slots[{slot_id}] component_path 非法: {exc}"
        ) from exc

    required_permissions_raw = entry.get("required_permissions") or []
    if not isinstance(required_permissions_raw, list):
        raise InvalidHostSlotContribution(
            f"host_slots[{slot_id}] required_permissions 必须是数组"
        )
    required_permissions = tuple(
        str(perm).strip()
        for perm in required_permissions_raw
        if str(perm or "").strip()
    )

    props_schema = _freeze_props_schema(entry.get("props_schema") or {})

    slot_priority_raw = entry.get("slot_priority", 100)
    try:
        slot_priority = int(slot_priority_raw)
    except (TypeError, ValueError) as exc:
        raise InvalidHostSlotContribution(
            f"host_slots[{slot_id}] slot_priority 必须是整数"
        ) from exc

    return ContributionDTO(
        plugin_id=plugin_id,
        slot_id=slot_id,
        component_path=component_path,
        required_permissions=required_permissions,
        props_schema=props_schema,
        slot_priority=slot_priority,
    )


def normalize_host_slot_entries(plugin_id: str, entries) -> Tuple[ContributionDTO, ...]:
    """规范化 manifest 中 host_slots 数组；空值返回空 tuple。"""
    if entries in (None, ""):
        return ()
    if not isinstance(entries, list):
        raise InvalidHostSlotContribution("host_slots 必须是数组")
    seen: set = set()
    normalized: List[ContributionDTO] = []
    for raw in entries:
        contribution = normalize_host_slot_entry(plugin_id, raw)
        key = (contribution.slot_id, contribution.component_path)
        if key in seen:
            raise InvalidHostSlotContribution(
                f"重复的 host_slots 贡献: slot_id={contribution.slot_id}, "
                f"component_path={contribution.component_path}"
            )
        seen.add(key)
        normalized.append(contribution)
    return tuple(normalized)


class SlotRegistry:
    """冻结风格的进程内 slot 贡献注册表（线程安全单例）。

    存储按 slot_id 分桶，桶内按 (slot_priority, plugin_id, component_path) 排序。
    一个 plugin 在同一 slot 内允许多条贡献（不同 component_path），但 (slot_id, plugin_id,
    component_path) 三元组在同一 slot 内必须唯一。
    """

    _instance: Optional["SlotRegistry"] = None
    _instance_lock = RLock()

    def __new__(cls):
        """双检锁单例构造，首次实例化时初始化各 slot 的空桶。"""
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    inst = super().__new__(cls)
                    inst._lock = RLock()
                    inst._by_slot: Dict[str, List[ContributionDTO]] = {
                        slot_id: [] for slot_id in RESERVED_SLOTS
                    }
                    cls._instance = inst
        return cls._instance

    @classmethod
    def reset(cls) -> None:
        """测试用：丢弃单例，下一次实例化会得到全新注册表。"""
        with cls._instance_lock:
            cls._instance = None

    def register_contribution(self, plugin_id: str, manifest_entry) -> ContributionDTO:
        """注册一条贡献并返回规范化后的 DTO。"""
        contribution = normalize_host_slot_entry(plugin_id, manifest_entry)
        with self._lock:
            bucket = self._by_slot.setdefault(contribution.slot_id, [])
            for existing in bucket:
                if (
                    existing.plugin_id == contribution.plugin_id
                    and existing.component_path == contribution.component_path
                ):
                    raise InvalidHostSlotContribution(
                        f"插件 {plugin_id} 已注册过相同的 slot 贡献: "
                        f"slot_id={contribution.slot_id}, "
                        f"component_path={contribution.component_path}"
                    )
            bucket.append(contribution)
            bucket.sort(
                key=lambda c: (c.slot_priority, c.plugin_id, c.component_path)
            )
        return contribution

    def register_contributions(
        self, plugin_id: str, entries
    ) -> Tuple[ContributionDTO, ...]:
        """批量注册（先全部校验，全部通过后才写入，失败不留半成品）。"""
        normalized = normalize_host_slot_entries(plugin_id, entries)
        with self._lock:
            # 先回滚式校验：避免某一条插入失败导致部分写入
            for contribution in normalized:
                bucket = self._by_slot.setdefault(contribution.slot_id, [])
                for existing in bucket:
                    if (
                        existing.plugin_id == contribution.plugin_id
                        and existing.component_path == contribution.component_path
                    ):
                        raise InvalidHostSlotContribution(
                            f"插件 {plugin_id} 已注册过相同的 slot 贡献: "
                            f"slot_id={contribution.slot_id}, "
                            f"component_path={contribution.component_path}"
                        )
            for contribution in normalized:
                bucket = self._by_slot.setdefault(contribution.slot_id, [])
                bucket.append(contribution)
                bucket.sort(
                    key=lambda c: (c.slot_priority, c.plugin_id, c.component_path)
                )
        return normalized

    def unregister_plugin(self, plugin_id: str) -> int:
        """删除某插件的所有贡献，返回删除条数。"""
        removed = 0
        with self._lock:
            for slot_id, bucket in self._by_slot.items():
                before = len(bucket)
                self._by_slot[slot_id] = [
                    c for c in bucket if c.plugin_id != plugin_id
                ]
                removed += before - len(self._by_slot[slot_id])
        return removed

    def list_contributions(self, slot_id: str) -> List[ContributionDTO]:
        """返回某 slot 的全部贡献（已按 slot_priority 升序排序）。

        slot_id 不在保留集合中时抛 KeyError，调用方需翻译为 HTTP 404。
        """
        if not is_reserved_slot_id(slot_id):
            raise KeyError(slot_id)
        with self._lock:
            bucket = self._by_slot.get(slot_id, [])
            return list(bucket)

    def all_contributions(self) -> Dict[str, List[ContributionDTO]]:
        """返回所有 slot 的贡献快照（仅供调试/审计）。"""
        with self._lock:
            return {
                slot_id: list(bucket)
                for slot_id, bucket in self._by_slot.items()
            }
