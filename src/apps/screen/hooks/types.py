from dataclasses import dataclass, field
from typing import Optional
from enum import Enum


class PanelAction(str, Enum):
    """面板 Hook 操作类型枚举。"""

    ADD = 'add'
    HIDE = 'hide'
    REPLACE = 'replace'


class StatAction(str, Enum):
    """统计卡片 Hook 操作类型枚举。"""

    ADD = 'add'
    HIDE = 'hide'


# 内置面板 ID（与 ScreenBottom 中的面板对应）
BUILTIN_PANELS = [
    'host_status', 'cpu', 'alarm_trend',
    'memory', 'network', 'average_load', 'disk',
]


@dataclass
class GridPosition:
    """显式网格坐标"""
    column: int  # 1-4，对应 Vuetify md 列
    row: int     # 0+，每列内的堆叠顺序


@dataclass
class PanelHookConfig:
    """面板 Hook 配置"""
    action: PanelAction
    target: Optional[str] = None          # hide/replace 时的目标面板 ID
    id: Optional[str] = None              # add 时必填
    title: str = ''
    entry_file: str = ''
    span: int = 3                         # 占用列数 (md)
    position: str = 'end'                 # 位置取值：'after:X' / 'before:X' / 'end' / 'start'
    grid_pos: Optional[GridPosition] = None
    priority: int = 0                     # 冲突优先级，默认 0

    def __post_init__(self):
        """校验面板 Hook 必填字段并转换网格坐标字典。

        Raises:
            ValueError: 缺少对应操作要求的 ``id`` 或 ``target``。
        """
        if self.action == PanelAction.ADD and not self.id:
            raise ValueError("add 操作必须指定 id")
        if self.action in (PanelAction.HIDE, PanelAction.REPLACE) and not self.target:
            raise ValueError("hide/replace 操作必须指定 target")
        if self.grid_pos is not None and isinstance(self.grid_pos, dict):
            self.grid_pos = GridPosition(**self.grid_pos)


@dataclass
class StatHookConfig:
    """统计卡片 Hook 配置"""
    action: StatAction
    target: Optional[str] = None          # hide 时指定要隐藏的内置卡片
    id: str = ''
    label: str = ''
    icon: str = 'mdi-chart-box'
    color: str = 'primary'
    order: int = 99                       # 插入顺序
    priority: int = 0

    def __post_init__(self):
        """校验隐藏统计卡片操作的必填目标字段。

        Raises:
            ValueError: ``hide`` 操作未指定 ``target``。
        """
        if self.action == StatAction.HIDE and not self.target:
            raise ValueError("hide 操作必须指定 target")


@dataclass
class PanelLayoutResult:
    """面板布局解析结果"""
    hidden: list = field(default_factory=list)
    replaced: dict = field(default_factory=dict)
    added: list = field(default_factory=list)


@dataclass
class StatLayoutResult:
    """统计卡片布局解析结果"""
    hidden: list = field(default_factory=list)
    added: list = field(default_factory=list)
