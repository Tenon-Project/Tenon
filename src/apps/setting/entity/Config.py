import copy
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, List, Any, Dict, Union

from src.util.i18n_tools import I18nText, i18n_text
from django.utils import timezone


VALID_COMPONENTS = frozenset({
    "text", "number", "switch", "select", "textarea",
    "password", "time", "slider", "hidden",
})


def _make_hashable(value: Any):
    """递归将嵌套容器转换为可哈希形式。

    Args:
        value: 任意 Python 值（支持字典、列表、元组与集合）。

    Returns:
        适用于 ``hash()`` 的可哈希表示。
    """
    if isinstance(value, dict):
        return tuple(
            sorted(
                ((key, _make_hashable(item)) for key, item in value.items()),
                key=lambda item: repr(item[0]),
            )
        )
    if isinstance(value, (list, tuple)):
        return tuple(_make_hashable(item) for item in value)
    if isinstance(value, set):
        return frozenset(_make_hashable(item) for item in value)
    try:
        hash(value)
    except TypeError:
        return repr(value)
    return value


@dataclass
class ConfigItemUI:
    """挂载在 ``ConfigItem`` 上的前端渲染元数据。"""

    label: Optional[Union[str, I18nText]] = None
    hint: Optional[Union[str, I18nText]] = None
    component: Optional[str] = None
    component_props: Dict[str, Any] = field(default_factory=dict)
    options: List[Dict[str, Any]] = field(default_factory=list)
    visible_if: Optional[Dict[str, Any]] = None
    readonly: bool = False
    resettable: bool = False
    auto_generate: bool = True
    order: int = 0
    required: bool = False

    def __post_init__(self):
        """校验声明的 UI 组件类型是否在受支持范围内。

        Raises:
            ValueError: ``component`` 非空且不在 ``VALID_COMPONENTS`` 中时抛出。
        """
        if self.component is not None and self.component not in VALID_COMPONENTS:
            raise ValueError(f"Invalid component: {self.component!r}, must be one of {sorted(VALID_COMPONENTS)}")

    def to_json_dict(self, section_name: str, field_name: str) -> dict:
        """将 UI 元数据序列化为 JSON 兼容字典。

        Args:
            section_name: 所属配置分组名称。
            field_name: 分组内的字段名称。

        Returns:
            包含本地化标签、提示、选项及标记位的字典。
        """
        return {
            "label": self._serialize_text(self.label, section_name, field_name, "label"),
            "hint": self._serialize_text(self.hint, section_name, field_name, "hint"),
            "component": self.component,
            "component_props": self.component_props,
            "options": self._serialize_options(),
            "visible_if": self.visible_if,
            "readonly": self.readonly,
            "resettable": self.resettable,
            "auto_generate": self.auto_generate,
            "order": self.order,
            "required": self.required,
        }

    @staticmethod
    def _serialize_text(value, section_name: str, field_name: str, suffix: str):
        """将 ``label``/``hint`` 序列化为 ``I18nText`` 字典或原样返回。

        Args:
            value: 原始字符串、``I18nText`` 实例或 ``None``。
            section_name: 所属配置分组名称。
            field_name: 分组内的字段名称。
            suffix: 元数据键后缀（``label`` 或 ``hint``）。

        Returns:
            序列化后的 ``I18nText`` 字典，或原始空值/非字符串值。
        """
        if isinstance(value, I18nText):
            return value.to_dict()
        if isinstance(value, str) and value:
            # 纯字符串自动包装为 I18nText
            from src.util.i18n_tools import i18n_text
            key = f"config.{section_name}.{field_name}.{suffix}"
            return i18n_text(key, fallback=value).to_dict()
        return value

    def _serialize_options(self):
        """序列化选项列表，转换其中的 ``I18nText`` 字段。

        Returns:
            包含已序列化 ``title`` 与 ``disabled_reason`` 的选项字典列表。
        """
        if not self.options:
            return self.options
        result = []
        for opt in self.options:
            item = dict(opt)
            # 序列化 title 和 disabled_reason 中的 I18nText
            if isinstance(item.get("title"), I18nText):
                item["title"] = item["title"].to_dict()
            if isinstance(item.get("disabled_reason"), I18nText):
                item["disabled_reason"] = item["disabled_reason"].to_dict()
            result.append(item)
        return result


@dataclass
class ConfigItem:
    """保存默认值、当前值、校验规则与 UI 元数据的类型化配置项。"""

    default_value: Any
    data_type: type = str
    verify: Optional[str] = None
    use_verify: bool = False
    value: Any = None
    last_modified_time: datetime = None
    ui: ConfigItemUI = field(default_factory=ConfigItemUI)

    def __post_init__(self):
        """当未指定 ``value`` 时深拷贝 ``default_value`` 作为初始值。"""
        if self.value is None:
            self.value = copy.deepcopy(self.default_value)

    def set(self, value: Any, touch: bool = True):
        """更新配置项值并按需刷新最后修改时间。

        Args:
            value: 要写入的新值。
            touch: 是否将 ``last_modified_time`` 更新为当前时间。

        Returns:
            更新后的配置值。
        """
        self.value = value
        if touch:
            self.last_modified_time = timezone.now()
        return self.value

    def reset(self, touch: bool = True):
        """将 ``value`` 恢复为 ``default_value`` 的深拷贝。

        Args:
            touch: 是否将 ``last_modified_time`` 更新为当前时间。

        Returns:
            恢复后的默认值。
        """
        return self.set(copy.deepcopy(self.default_value), touch=touch)

    def unwrap(self):
        """返回底层原始配置值。

        Returns:
            当前配置项存储的值。
        """
        return self.value

    def __repr__(self):
        """返回底层值的 ``repr()`` 字符串。

        Returns:
            ``self.value`` 的表示字符串。
        """
        return repr(self.value)

    def __str__(self):
        """返回底层值的 ``str()`` 字符串。

        Returns:
            ``self.value`` 的字符串形式。
        """
        return str(self.value)

    def __bool__(self):
        """返回底层值的布尔真值。

        Returns:
            ``self.value`` 的布尔值。
        """
        return bool(self.value)

    def __len__(self):
        """返回底层值的长度。

        Returns:
            ``self.value`` 的长度。
        """
        return len(self.value)

    def __iter__(self):
        """返回底层值的迭代器。

        Returns:
            ``iter(self.value)`` 生成的迭代器。
        """
        return iter(self.value)

    def __contains__(self, item):
        """判断元素是否存在于底层值中。

        Args:
            item: 要查找的元素。

        Returns:
            若 ``item`` 位于 ``self.value`` 中则返回 ``True``。
        """
        return item in self.value

    def __getitem__(self, item):
        """按索引或键读取底层值中的元素。

        Args:
            item: 索引或键名。

        Returns:
            ``self.value[item]`` 对应的元素。
        """
        return self.value[item]

    def __getattr__(self, item):
        """将未知属性访问委托给底层值。

        Args:
            item: 属性名。

        Returns:
            ``self.value`` 上的对应属性。
        """
        return getattr(self.value, item)

    def __eq__(self, other):
        """与另一 ``ConfigItem`` 或原始值比较相等性。

        Args:
            other: 比较操作数。

        Returns:
            值相等时返回 ``True``。
        """
        if isinstance(other, ConfigItem):
            other = other.value
        return self.value == other

    def __int__(self):
        """将底层值转换为整数。

        Returns:
            ``self.value`` 的整数值。
        """
        return int(self.value)

    def __float__(self):
        """将底层值转换为浮点数。

        Returns:
            ``self.value`` 的浮点值。
        """
        return float(self.value)

    def __add__(self, other):
        """计算底层值与 ``other`` 相加。

        Args:
            other: 右操作数。

        Returns:
            ``self.value + other`` 的结果。
        """
        return self.value + other

    def __radd__(self, other):
        """计算 ``other`` 与底层值相加。

        Args:
            other: 左操作数。

        Returns:
            ``other + self.value`` 的结果。
        """
        return other + self.value

    def __sub__(self, other):
        """计算底层值减去 ``other``。

        Args:
            other: 右操作数。

        Returns:
            ``self.value - other`` 的结果。
        """
        return self.value - other

    def __rsub__(self, other):
        """计算 ``other`` 减去底层值。

        Args:
            other: 左操作数。

        Returns:
            ``other - self.value`` 的结果。
        """
        return other - self.value

    def __mul__(self, other):
        """计算底层值乘以 ``other``。

        Args:
            other: 右操作数。

        Returns:
            ``self.value * other`` 的结果。
        """
        return self.value * other

    def __rmul__(self, other):
        """计算 ``other`` 乘以底层值。

        Args:
            other: 左操作数。

        Returns:
            ``other * self.value`` 的结果。
        """
        return other * self.value

    def __truediv__(self, other):
        """计算底层值除以 ``other``。

        Args:
            other: 右操作数。

        Returns:
            ``self.value / other`` 的结果。
        """
        return self.value / other

    def __rtruediv__(self, other):
        """计算 ``other`` 除以底层值。

        Args:
            other: 左操作数。

        Returns:
            ``other / self.value`` 的结果。
        """
        return other / self.value

    def __floordiv__(self, other):
        """计算底层值整除 ``other``。

        Args:
            other: 右操作数。

        Returns:
            ``self.value // other`` 的结果。
        """
        return self.value // other

    def __rfloordiv__(self, other):
        """计算 ``other`` 整除底层值。

        Args:
            other: 左操作数。

        Returns:
            ``other // self.value`` 的结果。
        """
        return other // self.value

    def __mod__(self, other):
        """计算底层值对 ``other`` 取模。

        Args:
            other: 右操作数。

        Returns:
            ``self.value % other`` 的结果。
        """
        return self.value % other

    def __rmod__(self, other):
        """计算 ``other`` 对底层值取模。

        Args:
            other: 左操作数。

        Returns:
            ``other % self.value`` 的结果。
        """
        return other % self.value

    def __pow__(self, other):
        """计算底层值的 ``other`` 次幂。

        Args:
            other: 指数操作数。

        Returns:
            ``self.value ** other`` 的结果。
        """
        return self.value ** other

    def __rpow__(self, other):
        """计算 ``other`` 的底层值次幂。

        Args:
            other: 底数操作数。

        Returns:
            ``other ** self.value`` 的结果。
        """
        return other ** self.value

    def __neg__(self):
        """返回底层值的相反数。

        Returns:
            ``-self.value`` 的结果。
        """
        return -self.value

    def __pos__(self):
        """对底层值应用一元正号。

        Returns:
            ``+self.value`` 的结果。
        """
        return +self.value

    def __abs__(self):
        """返回底层值的绝对值。

        Returns:
            ``abs(self.value)`` 的结果。
        """
        return abs(self.value)

    def __lt__(self, other):
        """判断底层值是否小于 ``other``。

        Args:
            other: 比较操作数。

        Returns:
            若 ``self.value < other`` 则返回 ``True``。
        """
        if isinstance(other, ConfigItem):
            other = other.value
        return self.value < other

    def __le__(self, other):
        """判断底层值是否小于等于 ``other``。

        Args:
            other: 比较操作数。

        Returns:
            若 ``self.value <= other`` 则返回 ``True``。
        """
        if isinstance(other, ConfigItem):
            other = other.value
        return self.value <= other

    def __gt__(self, other):
        """判断底层值是否大于 ``other``。

        Args:
            other: 比较操作数。

        Returns:
            若 ``self.value > other`` 则返回 ``True``。
        """
        if isinstance(other, ConfigItem):
            other = other.value
        return self.value > other

    def __ge__(self, other):
        """判断底层值是否大于等于 ``other``。

        Args:
            other: 比较操作数。

        Returns:
            若 ``self.value >= other`` 则返回 ``True``。
        """
        if isinstance(other, ConfigItem):
            other = other.value
        return self.value >= other

    def __ne__(self, other):
        """与另一 ``ConfigItem`` 或原始值比较不等性。

        Args:
            other: 比较操作数。

        Returns:
            值不相等时返回 ``True``。
        """
        if isinstance(other, ConfigItem):
            other = other.value
        return self.value != other

    def __hash__(self):
        """通过递归可哈希转换计算底层值的哈希值。

        Returns:
            整数哈希值。
        """
        return hash(_make_hashable(self.value))

    def value_from_object(self):
        """返回底层值以兼容 Django 序列化接口。

        Returns:
            当前配置项存储的值。
        """
        return self.value

    def deconstruct(self):
        """返回 Django 风格的解构元组用于序列化。

        Returns:
            ``(import_path, args, kwargs)`` 三元组。
        """
        return (
            f'src.apps.setting.entity.Config.ConfigItem',
            [],
            {'default_value': self.default_value, 'data_type': self.data_type, 'value': self.value}
        )


@dataclass
class ConfigVerifyError:
    """单个配置字段的校验失败描述对象。"""

    section: str
    field: str
    message: str

    def to_dict(self) -> dict:
        """将校验错误转换为可 JSON 序列化的字典。

        Returns:
            包含 ``section``、``field`` 与 ``message`` 的字典。
        """
        return {
            "section": self.section,
            "field": self.field,
            "message": self.message,
        }

    def __str__(self):
        """格式化包含分组与字段标识的错误消息。

        Returns:
            可读的错误字符串。
        """
        return f"[{self.section}.{self.field}]: {self.message}"


class _BaseConfigGroup:
    """声明式配置分组基类，为每个实例克隆独立的配置项。"""

    def __init__(self):
        """将类级声明的 ``ConfigItem`` 与子分组克隆到实例 ``self``。"""
        for name, attr in vars(type(self)).items():
            if isinstance(attr, ConfigItem):
                setattr(self, name, copy.deepcopy(attr))
            elif isinstance(attr, _BaseConfigGroup):
                setattr(self, name, attr.__class__())

    def __str__(self):
        """将配置分组树渲染为带缩进的字符串。

        Returns:
            格式化的配置字符串表示。
        """
        return self._to_str()

    def iter_items(self):
        """逐个产出直接声明在当前分组上的 ``(name, ConfigItem)`` 对。

        Yields:
            ``(字段名, ConfigItem)`` 元组。
        """
        for name, item in vars(self).items():
            if isinstance(item, ConfigItem):
                yield name, item

    def _to_str(self, indent=0):
        """带缩进递归格式化配置项与嵌套分组。

        Args:
            indent: 当前嵌套层级的前导空格数。

        Returns:
            多行格式化字符串。
        """
        lines = []
        prefix = " " * indent
        for name, attr in vars(self).items():
            if isinstance(attr, ConfigItem):
                lines.append(f"{prefix}{name}: {attr.value!r}")
            elif isinstance(attr, _BaseConfigGroup):
                lines.append(f"{prefix}{name}:")
                lines.append(attr._to_str(indent + 4))
        return "\n".join(lines)


class base(_BaseConfigGroup):
    """基础站点标识与访问 URL 配置分组。"""

    website_url = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(label="站点URL", hint="系统访问地址，如 https://panel.example.com", resettable=True, order=20),
    )
    website_name = ConfigItem(
        default_value="Tenon",
        data_type=str,
        ui=ConfigItemUI(label="站点名称", hint="显示在浏览器标题栏和登录页", resettable=True, order=30, required=True),
    )


class security(_BaseConfigGroup):
    """账户保护、密码复杂度、OTP 与锁定策略配置分组。"""

    password_level = ConfigItem(
        default_value=1,
        data_type=int,
        verify=r"[1-4]",
        use_verify=True,
        ui=ConfigItemUI(
            label="密码安全等级",
            hint="用户密码需要满足的复杂度要求，等级越高要求越严格",
            component="select",
            options=[
                {"title": i18n_text("settings.options.passwordLevel.basic", "基础"), "value": 1},
                {"title": i18n_text("settings.options.passwordLevel.medium", "中等"), "value": 2},
                {"title": i18n_text("settings.options.passwordLevel.strong", "强"), "value": 3},
                {"title": i18n_text("settings.options.passwordLevel.extreme", "极强"), "value": 4},
            ],
            order=10,
        ),
    )
    force_otp_bind = ConfigItem(
        default_value=False,
        data_type=bool,
        ui=ConfigItemUI(label="强制绑定OTP令牌", hint="开启后所有用户必须绑定OTP才能登录", component="switch", order=20),
    )
    otp_trust_max_hours = ConfigItem(
        default_value=4,
        data_type=int,
        ui=ConfigItemUI(
            label="二次验证信任窗上限(小时)",
            hint="通过一次二次验证后免重复验证的最长时间；0 表示每次都需验证",
            component="slider",
            component_props={"min": 0, "max": 24, "step": 1},
            order=25,
        ),
    )
    auth_code_resend_interval = ConfigItem(
        default_value=60,
        data_type=int,
        ui=ConfigItemUI(
            label="验证码重发间隔(秒)",
            hint="同一验证码两次发送的最小间隔",
            component="slider",
            component_props={"min": 10, "max": 300, "step": 10},
            order=30,
        ),
    )
    auth_code_timeout = ConfigItem(
        default_value=5,
        data_type=int,
        ui=ConfigItemUI(
            label="验证码超时时间(分)",
            hint="验证码有效时长",
            component="slider",
            component_props={"min": 1, "max": 60, "step": 1},
            order=40,
        ),
    )
    auth_code_length = ConfigItem(
        default_value=8,
        data_type=int,
        ui=ConfigItemUI(
            label="验证码长度",
            hint="OTP验证码位数",
            component="slider",
            component_props={"min": 4, "max": 16, "step": 1},
            order=50,
        ),
    )
    login_error_count = ConfigItem(
        default_value=5,
        data_type=int,
        ui=ConfigItemUI(
            label="登录失败次数限制",
            hint="连续失败达到此数后锁定账户",
            component="slider",
            component_props={"min": 1, "max": 100, "step": 1},
            order=60,
        ),
    )
    login_expiry = ConfigItem(
        default_value=1,
        data_type=int,
        ui=ConfigItemUI(
            label="限制登录时长(分钟)",
            hint="账户锁定持续时间",
            component="slider",
            component_props={"min": 1, "max": 1440, "step": 1},
            order=70,
        ),
    )
    account_lock_threshold = ConfigItem(
        default_value=5,
        data_type=int,
        ui=ConfigItemUI(
            label="账户锁定阈值",
            hint="同一账户累计失败达到此数后暂时锁定",
            component="number",
            component_props={"min": 1, "max": 100, "step": 1},
            order=80,
        ),
    )
    account_lock_minutes = ConfigItem(
        default_value=5,
        data_type=int,
        ui=ConfigItemUI(
            label="账户锁定时长（分钟）",
            hint="账户登录失败保护锁定的持续时间",
            component="number",
            component_props={"min": 1, "max": 1440, "step": 1},
            order=90,
        ),
    )
    ip_lock_threshold = ConfigItem(
        default_value=20,
        data_type=int,
        ui=ConfigItemUI(
            label="来源 IP 锁定阈值",
            hint="同一来源 IP 累计失败达到此数后暂时锁定",
            component="number",
            component_props={"min": 1, "max": 1000, "step": 1},
            order=100,
        ),
    )
    ip_lock_minutes = ConfigItem(
        default_value=15,
        data_type=int,
        ui=ConfigItemUI(
            label="来源 IP 锁定时长（分钟）",
            hint="来源 IP 登录失败保护锁定的持续时间",
            component="number",
            component_props={"min": 1, "max": 1440, "step": 1},
            order=110,
        ),
    )


class two_factor(_BaseConfigGroup):
    """二次验证核心配置分组。"""

    enabled = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="启用二次验证核心",
            hint="关闭后系统不再要求或校验插件化二次验证",
            component="switch",
            resettable=True,
            order=10,
        ),
    )
    preferred_provider = ConfigItem(
        default_value="totp",
        data_type=str,
        ui=ConfigItemUI(
            label="默认二次验证方式",
            hint="新绑定时默认使用的二次验证方式",
            component="select",
            component_props={
                "remote_options": {
                    "url": "/api/auth/2fa/providers",
                    "items_path": "list",
                    "value_field": "id",
                    "fallback_value_field": "id",
                    "label_fields": ["name", "id"],
                    "pageSize": 100,
                },
            },
            options=[
                {"title": "TOTP (totp)", "value": "totp"},
            ],
            visible_if={"two_factor.enabled": True},
            resettable=True,
            order=20,
            required=True,
        ),
    )


class captcha(_BaseConfigGroup):
    """登录验证码策略与服务商配置分组。"""

    enabled = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="启用登录验证码",
            hint="密码错误达到阈值后要求登录验证码",
            component="switch",
            resettable=True,
            order=10,
        ),
    )
    provider = ConfigItem(
        default_value="traditional",
        data_type=str,
        ui=ConfigItemUI(
            label="验证码服务商",
            hint="当前使用的登录验证码提供方",
            component="select",
            component_props={
                "remote_options": {
                    "url": "/api/captcha/providers",
                    "items_path": "list",
                    "value_field": "id",
                    "fallback_value_field": "id",
                    "label_fields": ["name", "id"],
                    "pageSize": 100,
                    "params": {"include_disabled": "true"},
                },
            },
            options=[
                {"title": "传统图形验证码 (traditional)", "value": "traditional"},
            ],
            visible_if={"captcha.enabled": True},
            resettable=True,
            order=20,
            required=True,
        ),
    )
    trigger_after_failures = ConfigItem(
        default_value=1,
        data_type=int,
        ui=ConfigItemUI(
            label="触发失败次数",
            hint="同一 IP + 用户名密码错误达到该次数后启用验证码",
            component="number",
            component_props={"min": 1, "max": 100, "step": 1},
            visible_if={"captcha.enabled": True},
            resettable=True,
            order=30,
        ),
    )


class oauth2(_BaseConfigGroup):
    """第三方 OAuth2 登录配置分组。"""

    enabled = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="启用 OAuth2 登录",
            hint="控制 OAuth2 第三方登录总开关",
            component="switch",
            resettable=True,
            order=10,
        ),
    )
    auto_create_user = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="自动创建用户",
            hint="首次通过第三方账号登录时自动创建本地用户",
            component="switch",
            visible_if={"oauth2.enabled": True},
            resettable=True,
            order=20,
        ),
    )
    default_permission_group = ConfigItem(
        default_value="普通用户(user)",
        data_type=str,
        ui=ConfigItemUI(
            label="默认权限组",
            hint="自动创建用户时使用的权限组名称，留空时使用普通用户(user)",
            component="text",
            visible_if={"oauth2.auto_create_user": True},
            resettable=True,
            order=30,
        ),
    )
    frontend_callback_url = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(
            label="前端回跳地址",
            hint="登录成功后的默认前端跳转地址；会追加 access、refresh、provider 参数",
            component="text",
            visible_if={"oauth2.enabled": True},
            resettable=True,
            order=40,
        ),
    )
    state_ttl_seconds = ConfigItem(
        default_value=600,
        data_type=int,
        ui=ConfigItemUI(
            label="State 有效期",
            hint="OAuth2 state 临时凭证有效期，单位秒",
            component="number",
            component_props={"min": 60, "max": 3600, "step": 60},
            visible_if={"oauth2.enabled": True},
            resettable=True,
            order=50,
        ),
    )
    login_ticket_ttl_seconds = ConfigItem(
        default_value=300,
        data_type=int,
        ui=ConfigItemUI(
            label="登录票据有效期",
            hint="OAuth2 二次验证登录票据有效期，单位秒",
            component="number",
            component_props={"min": 60, "max": 3600, "step": 60},
            visible_if={"oauth2.enabled": True},
            resettable=True,
            order=60,
        ),
    )


class node(_BaseConfigGroup):
    """节点心跳、超时、诊断与时钟偏差配置分组。"""

    timeout = ConfigItem(
        default_value=30000,
        data_type=int,
        ui=ConfigItemUI(
            label="超时下线时间(毫秒)",
            hint="节点无响应超过此时长标记为离线",
            component="slider",
            component_props={"min": 5000, "max": 60000, "step": 1000},
            order=10,
        ),
    )
    heartbeat_time = ConfigItem(
        default_value=3000,
        data_type=int,
        ui=ConfigItemUI(
            label="心跳包间隔(毫秒)",
            hint="节点向面板发送心跳的频率",
            component="slider",
            component_props={"min": 1000, "max": 30000, "step": 1000},
            order=20,
        ),
    )
    diagnostic_retention_days = ConfigItem(
        default_value=7,
        data_type=int,
        ui=ConfigItemUI(
            label="节点诊断包保留天数",
            hint="诊断制品到期后自动删除，保留最小任务审计事实",
            component="number",
            component_props={"min": 1, "max": 90, "step": 1},
            resettable=True,
            order=30,
        ),
    )
    system_log_retention_hours = ConfigItem(
        default_value=24,
        data_type=int,
        ui=ConfigItemUI(
            label="节点受限日志保留小时数",
            hint="受限日志导出到期后清除正文，仅保留最小审计事实",
            component="number",
            component_props={"min": 1, "max": 168, "step": 1},
            resettable=True,
            order=40,
        ),
    )
    clock_offset_warning_seconds = ConfigItem(
        default_value=300,
        data_type=int,
        ui=ConfigItemUI(
            label="节点时钟偏差告警阈值（秒）",
            hint="时间诊断发现与 Panel 时钟偏差超过此值时创建节点告警",
            component="number",
            component_props={"min": 10, "max": 3600, "step": 10},
            resettable=True,
            order=50,
        ),
    )


class node_usage(_BaseConfigGroup):
    """节点遥测上报间隔与保留时限配置分组。"""

    upload_data_interval = ConfigItem(
        default_value=3,
        data_type=int,
        ui=ConfigItemUI(
            label="运行数据提交间隔(秒)",
            hint="节点上报监控数据的频率",
            component="slider",
            component_props={"min": 1, "max": 60, "step": 1},
            order=10,
        ),
    )
    data_save_interval = ConfigItem(
        default_value=5,
        data_type=int,
        ui=ConfigItemUI(
            label="存储粒度(分)",
            hint="时序数据聚合写入的时间粒度",
            component="slider",
            component_props={"min": 1, "max": 60, "step": 1},
            order=20,
        ),
    )
    data_storage_time = ConfigItem(
        default_value=180,
        data_type=int,
        ui=ConfigItemUI(
            label="使用数据存储时限(天)",
            hint="超过此时长的监控数据自动清理",
            component="slider",
            component_props={"min": 7, "max": 365, "step": 1},
            resettable=True,
            order=30,
        ),
    )


class storage(_BaseConfigGroup):
    """节点存储配额、保留 TTL、垃圾回收与本地对象存储根目录配置。"""

    data_root_default = ConfigItem(
        default_value="data/plugin_runtime",
        data_type=str,
        ui=ConfigItemUI(
            label="节点数据根目录默认值",
            hint="新安装节点的工作负载、缓存与留存目录所在位置",
            resettable=True,
            order=10,
        ),
    )
    node_quota_gb = ConfigItem(
        default_value=0,
        data_type=int,
        ui=ConfigItemUI(
            label="单节点存储配额(GB)",
            hint="节点数据目录占用上限，0 表示不限制",
            component="slider",
            component_props={"min": 0, "max": 4096, "step": 10},
            resettable=True,
            order=20,
        ),
    )
    workload_ttl_hours = ConfigItem(
        default_value=168,
        data_type=int,
        ui=ConfigItemUI(
            label="工作负载目录保留(小时)",
            hint="任务结束后工作目录保留时长，超时由回收任务清理",
            component="slider",
            component_props={"min": 1, "max": 720, "step": 1},
            resettable=True,
            order=30,
        ),
    )
    cache_ttl_hours = ConfigItem(
        default_value=24,
        data_type=int,
        ui=ConfigItemUI(
            label="缓存目录保留(小时)",
            hint="下载缓存与临时构建产物保留时长",
            component="slider",
            component_props={"min": 1, "max": 240, "step": 1},
            resettable=True,
            order=40,
        ),
    )
    retained_ttl_days = ConfigItem(
        default_value=30,
        data_type=int,
        ui=ConfigItemUI(
            label="留存产物保留(天)",
            hint="需要长期保留的产物目录保留时长",
            component="slider",
            component_props={"min": 1, "max": 365, "step": 1},
            resettable=True,
            order=50,
        ),
    )
    gc_interval_minutes = ConfigItem(
        default_value=30,
        data_type=int,
        ui=ConfigItemUI(
            label="回收扫描间隔(分)",
            hint="节点检查并清理超期目录的频率",
            component="slider",
            component_props={"min": 5, "max": 1440, "step": 5},
            resettable=True,
            order=60,
        ),
    )
    min_free_percent = ConfigItem(
        default_value=10,
        data_type=int,
        ui=ConfigItemUI(
            label="最小剩余空间(%)",
            hint="低于该比例时优先回收缓存目录并告警",
            component="slider",
            component_props={"min": 1, "max": 50, "step": 1},
            resettable=True,
            order=70,
        ),
    )
    docker_prune_enabled = ConfigItem(
        default_value=False,
        data_type=bool,
        ui=ConfigItemUI(
            label="自动清理训练临时镜像",
            hint="仅清理带本系统临时标记的镜像与构建缓存",
            component="switch",
            order=80,
        ),
    )
    docker_prune_threshold_percent = ConfigItem(
        default_value=80,
        data_type=int,
        ui=ConfigItemUI(
            label="触发清理的磁盘占用(%)",
            hint="节点数据目录所在分区达到该占用比例时触发清理",
            component="slider",
            component_props={"min": 50, "max": 95, "step": 5},
            visible_if={"storage.docker_prune_enabled": True},
            resettable=True,
            order=90,
        ),
    )
    docker_builder_cache_gb = ConfigItem(
        default_value=20,
        data_type=int,
        ui=ConfigItemUI(
            label="保留构建缓存(GB)",
            hint="构建缓存超过该体积时清理超出部分",
            component="slider",
            component_props={"min": 0, "max": 500, "step": 5},
            visible_if={"storage.docker_prune_enabled": True},
            resettable=True,
            order=100,
        ),
    )
    object_local_root = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(
            label="对象存储本地根目录",
            hint="留空沿用环境变量 S3_LOCAL_ROOT；仅在界面覆盖时填写",
            resettable=True,
            order=110,
        ),
    )


class disk_management(_BaseConfigGroup):
    """磁盘采集、挂载变更、破坏性操作及健康监测配置分组。"""

    enable_read = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="启用磁盘信息采集",
            hint="采集设备清单、健康状态、温度与寿命",
            component="switch",
            order=10,
        ),
    )
    enable_mutation = ConfigItem(
        default_value=False,
        data_type=bool,
        ui=ConfigItemUI(
            label="启用挂载与网络存储管理",
            hint="允许挂载、卸载磁盘以及连接 SMB/NFS/iSCSI",
            component="switch",
            order=20,
        ),
    )
    enable_destructive = ConfigItem(
        default_value=False,
        data_type=bool,
        ui=ConfigItemUI(
            label="启用分区与文件系统操作",
            hint="允许创建分区、格式化与 RAID/ZFS 变更，操作会销毁数据",
            component="switch",
            order=30,
        ),
    )
    destructive_require_otp = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="破坏性操作要求二次验证",
            hint="提交分区或格式化操作时要求动态验证码",
            component="switch",
            visible_if={"disk_management.enable_destructive": True},
            order=40,
        ),
    )
    health_collect_interval_minutes = ConfigItem(
        default_value=10,
        data_type=int,
        ui=ConfigItemUI(
            label="健康采集间隔(分)",
            hint="节点上报磁盘健康数据的频率",
            component="slider",
            component_props={"min": 1, "max": 1440, "step": 1},
            resettable=True,
            order=50,
        ),
    )
    health_retention_days = ConfigItem(
        default_value=90,
        data_type=int,
        ui=ConfigItemUI(
            label="健康数据保留(天)",
            hint="温度与寿命趋势的保留时长",
            component="slider",
            component_props={"min": 7, "max": 365, "step": 1},
            resettable=True,
            order=60,
        ),
    )


class node_default_alarm_setting(_BaseConfigGroup):
    """应用于新注册节点的默认告警阈值配置分组。"""

    enable = ConfigItem(
        default_value=False,
        data_type=bool,
        ui=ConfigItemUI(label="启用默认告警", hint="新注册节点自动应用此告警配置", component="switch", order=10),
    )
    delay_seconds = ConfigItem(
        default_value=360,
        data_type=int,
        ui=ConfigItemUI(
            label="告警延迟时间(秒)",
            hint="持续异常超过此时长才触发告警",
            component="slider",
            component_props={"min": 60, "max": 3600, "step": 60},
            visible_if={"node_default_alarm_setting.enable": True},
            order=20,
        ),
    )
    interval = ConfigItem(
        default_value=60,
        data_type=int,
        ui=ConfigItemUI(
            label="告警间隔时间(秒)",
            hint="同一告警两次通知的最小间隔",
            component="slider",
            component_props={"min": 10, "max": 600, "step": 10},
            visible_if={"node_default_alarm_setting.enable": True},
            order=30,
        ),
    )
    cpu__enable = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(label="启用CPU告警", hint="CPU使用率超过阈值时告警", component="switch", visible_if={"node_default_alarm_setting.enable": True}, order=40),
    )
    cpu__threshold = ConfigItem(
        default_value=80,
        data_type=int,
        ui=ConfigItemUI(
            label="CPU告警阈值(%)",
            hint="CPU使用率超过此百分比触发告警",
            component="slider",
            component_props={"min": 1, "max": 100, "step": 1},
            visible_if={"node_default_alarm_setting.cpu__enable": True},
            order=50,
        ),
    )
    memory__enable = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(label="启用内存告警", hint="内存使用率超过阈值时告警", component="switch", visible_if={"node_default_alarm_setting.enable": True}, order=60),
    )
    memory__threshold = ConfigItem(
        default_value=75,
        data_type=int,
        ui=ConfigItemUI(
            label="内存告警阈值(%)",
            hint="内存使用率超过此百分比触发告警",
            component="slider",
            component_props={"min": 1, "max": 100, "step": 1},
            visible_if={"node_default_alarm_setting.memory__enable": True},
            order=70,
        ),
    )
    network__enable = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(label="启用网络告警", hint="网络流量超过阈值时告警", component="switch", visible_if={"node_default_alarm_setting.enable": True}, order=80),
    )
    network__send_threshold = ConfigItem(
        default_value=104858074,
        data_type=int,
        ui=ConfigItemUI(
            label="网络发送阈值(字节)",
            hint="每秒发送流量超过此值触发告警",
            component="number",
            visible_if={"node_default_alarm_setting.network__enable": True},
            order=90,
        ),
    )
    network__receive_threshold = ConfigItem(
        default_value=104858074,
        data_type=int,
        ui=ConfigItemUI(
            label="网络接收阈值(字节)",
            hint="每秒接收流量超过此值触发告警",
            component="number",
            visible_if={"node_default_alarm_setting.network__enable": True},
            order=100,
        ),
    )


class gpu_alert(_BaseConfigGroup):
    """GPU 健康告警的全局策略；阈值集中于此，避免散落在前端。"""

    enable = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(label="启用 GPU 告警", hint="关闭后既不定时采集也不发送任何 GPU 通知", component="switch", order=10),
    )
    collect_interval_minutes = ConfigItem(
        default_value=30,
        data_type=int,
        ui=ConfigItemUI(
            label="自动采集周期(分钟)",
            hint="0 表示仅手动采集；采集只执行只读的 nvidia-smi 查询",
            component="slider",
            component_props={"min": 0, "max": 1440, "step": 5},
            visible_if={"gpu_alert.enable": True},
            order=20,
        ),
    )
    ecc_uncorrected_enable = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="不可纠正 ECC 告警",
            hint="出现或新增不可纠正 ECC 错误时立即告警",
            component="switch",
            visible_if={"gpu_alert.enable": True},
            order=30,
        ),
    )
    ecc_corrected_delta_enable = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="可纠正 ECC 增长告警",
            hint="可纠正 ECC 计数较上次采集增长时告警",
            component="switch",
            visible_if={"gpu_alert.enable": True},
            order=40,
        ),
    )
    retired_pages_enable = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="退役页与行重映射告警",
            hint="出现待退役页或行重映射失败时告警",
            component="switch",
            visible_if={"gpu_alert.enable": True},
            order=50,
        ),
    )
    nvlink_down_enable = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="NVLink 链路告警",
            hint="任意 NVLink 链路速率降为 0 时告警",
            component="switch",
            visible_if={"gpu_alert.enable": True},
            order=60,
        ),
    )
    throttle_enable = ConfigItem(
        default_value=False,
        data_type=bool,
        ui=ConfigItemUI(
            label="降频原因告警",
            hint="存在降频原因时告警；默认关闭以避免正常空闲降频产生噪声",
            component="switch",
            visible_if={"gpu_alert.enable": True},
            order=70,
        ),
    )
    temperature_c = ConfigItem(
        default_value=85,
        data_type=int,
        ui=ConfigItemUI(
            label="高温阈值(℃)",
            hint="GPU 温度达到此值时告警",
            component="slider",
            component_props={"min": 60, "max": 110, "step": 1},
            visible_if={"gpu_alert.enable": True},
            order=80,
        ),
    )
    notify_cooldown_minutes = ConfigItem(
        default_value=60,
        data_type=int,
        ui=ConfigItemUI(
            label="重复通知冷却(分钟)",
            hint="同一告警级别在冷却期内不重复发送，级别升级立即发送",
            component="slider",
            component_props={"min": 5, "max": 1440, "step": 5},
            visible_if={"gpu_alert.enable": True},
            order=90,
        ),
    )
    notify_fallback_enabled = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="无节点组时回退通知",
            hint="节点未绑定主节点组时，通知持有资产查看权限的用户",
            component="switch",
            visible_if={"gpu_alert.enable": True},
            order=100,
        ),
    )


class message(_BaseConfigGroup):
    """通知渠道与 SMTP 邮件配置分组。"""

    message_send_type = ConfigItem(
        default_value=["site", "email"],
        data_type=list,
        ui=ConfigItemUI(
            label="消息发送渠道",
            hint="支持多选已启用的通知渠道",
            component="select",
            component_props={"multiple": True, "chips": True, "closable-chips": True},
            options=[
                {"title": "站内信", "value": "site"},
                {"title": "邮件", "value": "email"},
            ],
            order=10,
            required=True,
        ),
    )
    email_method = ConfigItem(
        default_value="stp",
        data_type=str,
        verify=r"stp|smtp",
        use_verify=True,
        ui=ConfigItemUI(
            label="邮件发送方式",
            component="select",
            options=[
                {"title": "STP", "value": "stp"},
                {"title": "SMTP", "value": "smtp"},
            ],
            visible_if={"message.message_send_type": "email"},
            order=20,
        ),
    )
    email_host = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(label="邮件服务器地址", hint="SMTP服务器主机名或IP", visible_if={"message.message_send_type": "email"}, order=30),
    )
    email_port = ConfigItem(
        default_value=8080,
        data_type=int,
        ui=ConfigItemUI(
            label="邮件服务器端口",
            hint="SMTP服务端口",
            component="slider",
            component_props={"min": 1, "max": 65535, "step": 1},
            visible_if={"message.message_send_type": "email"},
            order=40,
        ),
    )
    email_username = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(label="邮件用户名", hint="SMTP登录用户名", visible_if={"message.message_send_type": "email"}, order=50),
    )
    email_password = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(label="邮件密码", hint="SMTP登录密码", component="password", visible_if={"message.message_send_type": "email"}, order=60),
    )
    email_ssl = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(label="使用SSL", hint="启用SSL/TLS加密连接", component="switch", visible_if={"message.message_send_type": "email"}, order=70),
    )
    email_from_address = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(label="发件人地址", hint="邮件中显示的发件人邮箱", visible_if={"message.message_send_type": "email"}, order=80),
    )
    email_from_name = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(label="发件人名称", hint="邮件中显示的发件人名称", visible_if={"message.message_send_type": "email"}, order=90),
    )


class terminal_audit(_BaseConfigGroup):
    """终端命令审计与 AI 安全评估配置分组。"""

    enable = ConfigItem(
        default_value=False,
        data_type=bool,
        ui=ConfigItemUI(label="启用终端审计", hint="记录终端会话中的命令执行", component="switch", order=10),
    )
    disable_tab_key = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(label="禁用Tab键补全", hint="防止通过Tab键探测系统命令", component="switch", visible_if={"terminal_audit.enable": True}, order=20),
    )
    warn_command_list = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(label="警告命令列表", hint="执行前弹出警告的命令，每行一条正则", component="textarea", component_props={"language": "regex-list"}, visible_if={"terminal_audit.enable": True}, order=30),
    )
    danger_command_list = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(label="危险命令列表", hint="需要二次确认才能执行的命令，每行一条正则", component="textarea", component_props={"language": "regex-list"}, visible_if={"terminal_audit.enable": True}, order=40),
    )
    danger_command_mode = ConfigItem(
        default_value="off",
        data_type=str,
        verify=r"off|warn|block|ai",
        use_verify=True,
        ui=ConfigItemUI(
            label="危险命令处理模式",
            hint="终端与命令执行遇到危险命令时的处理方式",
            component="select",
            options=[
                {"title": i18n_text("settings.options.dangerCommandMode.off", "关闭"), "value": "off"},
                {"title": i18n_text("settings.options.dangerCommandMode.warn", "仅警告"), "value": "warn"},
                {"title": i18n_text("settings.options.dangerCommandMode.block", "规则拦截"), "value": "block"},
                {"title": i18n_text("settings.options.dangerCommandMode.ai", "规则+AI评估"), "value": "ai"},
            ],
            visible_if={"terminal_audit.enable": True},
            order=45,
        ),
    )
    disable_command_list = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(label="禁止命令列表", hint="完全禁止执行的命令，每行一条正则", component="textarea", component_props={"language": "regex-list"}, visible_if={"terminal_audit.enable": True}, order=50),
    )
    ai_safety_enabled = ConfigItem(
        default_value=False,
        data_type=bool,
        ui=ConfigItemUI(label="启用AI安全评估", hint="使用AI大模型评估命令风险", component="switch", visible_if={"terminal_audit.danger_command_mode": "ai"}, order=60),
    )
    ai_safety_llm_connector = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(
            label="AI安全评估供应商",
            hint="选择已配置的 LLM 供应商；留空时使用默认供应商",
            component="select",
            component_props={
                "remote_options": {
                    "url": "/api/llm/providers",
                    "items_path": "options",
                    "value_field": "value",
                    "label_fields": ["title"],
                },
            },
            visible_if={"terminal_audit.ai_safety_enabled": True},
            order=70,
        ),
    )
    ai_safety_llm_model = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(
            label="AI安全评估模型",
            hint="留空时使用该供应商目录里的首个启用模型",
            component="select",
            component_props={
                "remote_options": {
                    "url": "/api/llm/providers/models",
                    "items_path": "options",
                    "value_field": "value",
                    "label_fields": ["title"],
                    "params": {"provider_key": "terminal_audit.ai_safety_llm_connector"},
                },
            },
            visible_if={"terminal_audit.ai_safety_enabled": True},
            order=80,
        ),
    )
    ai_safety_threshold = ConfigItem(
        default_value=0.6,
        data_type=float,
        ui=ConfigItemUI(
            label="AI风险阈值",
            hint="AI评估风险分数超过此值需要审批 (0.0-1.0)",
            component="slider",
            component_props={"min": 0.0, "max": 1.0, "step": 0.05},
            visible_if={"terminal_audit.ai_safety_enabled": True},
            order=90,
        ),
    )
    ai_safety_timeout_s = ConfigItem(
        default_value=10,
        data_type=int,
        ui=ConfigItemUI(
            label="AI评估超时(秒)",
            hint="AI评估请求超时时间",
            component="slider",
            component_props={"min": 3, "max": 60, "step": 1},
            visible_if={"terminal_audit.ai_safety_enabled": True},
            order=100,
        ),
    )
    ai_safety_cache_ttl_s = ConfigItem(
        default_value=3600,
        data_type=int,
        ui=ConfigItemUI(
            label="AI评估缓存时间(秒)",
            hint="相同命令的AI评估结果缓存时长",
            component="slider",
            component_props={"min": 60, "max": 86400, "step": 60},
            visible_if={"terminal_audit.ai_safety_enabled": True},
            order=110,
        ),
    )


class approval(_BaseConfigGroup):
    """审批流程运行模式配置分组。"""

    operating_mode = ConfigItem(
        default_value="standard",
        data_type=str,
        verify=r"standard|small_team|solo_owner",
        use_verify=True,
        ui=ConfigItemUI(
            label="审批运行模式",
            hint="决定高风险操作需要几名审批人，以及是否允许本人审批自己的请求。个人所有者模式下你的请求会自动通过并记入审计日志",
            component="select",
            options=[
                # title 用 I18nText 声明，前端按 settings.options.* 语言包渲染，
                # 缺失翻译时回退这里的中文标题。
                {"title": i18n_text("settings.options.approvalOperatingMode.standard", "标准团队"), "value": "standard"},
                {"title": i18n_text("settings.options.approvalOperatingMode.small_team", "小团队"), "value": "small_team"},
                {"title": i18n_text("settings.options.approvalOperatingMode.solo_owner", "个人所有者"), "value": "solo_owner"},
            ],
            order=10,
        ),
    )


class guard(_BaseConfigGroup):
    """审批与操作确认（Guard）设置。"""

    preset = ConfigItem(
        default_value="personal",
        data_type=str,
        verify=r"personal|small_team|standard|strict",
        use_verify=True,
        ui=ConfigItemUI(
            label="审批预设",
            hint="个人、小团队、标准或严格；切换只影响新发起的操作",
            component="select",
            options=[
                {"title": i18n_text("settings.options.guardPreset.personal", "个人"), "value": "personal"},
                {"title": i18n_text("settings.options.guardPreset.small_team", "小团队"), "value": "small_team"},
                {"title": i18n_text("settings.options.guardPreset.standard", "标准"), "value": "standard"},
                {"title": i18n_text("settings.options.guardPreset.strict", "严格"), "value": "strict"},
            ],
            order=10,
        ),
    )
    receipt_ttl_seconds = ConfigItem(
        default_value=120,
        data_type=int,
        verify=r"^\d+$",
        use_verify=True,
        ui=ConfigItemUI(label="回执有效期(秒)", hint="交互式操作确认后回执的有效时间", component="number", order=20),
    )
    challenge_ttl_seconds = ConfigItem(
        default_value=600,
        data_type=int,
        verify=r"^\d+$",
        use_verify=True,
        ui=ConfigItemUI(label="确认挑战有效期(秒)", hint="确认弹窗未操作时的有效时间", component="number", order=30),
    )
    offline_ticket_ttl_seconds = ConfigItem(
        default_value=900,
        data_type=int,
        verify=r"^\d+$",
        use_verify=True,
        ui=ConfigItemUI(label="离线确认链接有效期(秒)", hint="邮件或 IM 确认链接的有效时间", component="number", order=40),
    )
    cooldown_default_seconds = ConfigItem(
        default_value=10,
        data_type=int,
        verify=r"^\d+$",
        use_verify=True,
        ui=ConfigItemUI(label="默认冷静期(秒)", hint="高风险操作确认后等待多久才提交", component="number", order=50),
    )
    agent_risk_bump = ConfigItem(
        default_value=False,
        data_type=bool,
        ui=ConfigItemUI(label="Agent 风险上调", hint="Agent 或 MCP 发起的操作自动提高一级风险", component="switch", order=60),
    )
    grant_suggest_threshold = ConfigItem(
        default_value=3,
        data_type=int,
        verify=r"^\d+$",
        use_verify=True,
        ui=ConfigItemUI(label="预授权建议阈值", hint="30 天内同类操作确认达到该次数后提示发放预授权", component="number", order=70),
    )
    approval_backend = ConfigItem(
        default_value="builtin",
        data_type=str,
        ui=ConfigItemUI(label="团队审批后端", hint="内置后端或已安装插件声明的后端 ID", component="text", order=80),
    )
    approval_backend_by_kind = ConfigItem(
        default_value={},
        data_type=dict,
        ui=ConfigItemUI(label="按类型指定审批后端", component="hidden", order=90),
    )
    nudge_interval_minutes = ConfigItem(
        default_value=30,
        data_type=int,
        verify=r"^\d+$",
        use_verify=True,
        ui=ConfigItemUI(label="催办间隔(分钟)", hint="同一审批单两次催办的最小间隔", component="number", order=100),
    )
    daily_digest_time = ConfigItem(
        default_value="09:00",
        data_type=str,
        ui=ConfigItemUI(label="每日摘要时间", hint="格式 HH:MM", component="time", order=110),
    )
    im_callback_secret = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(label="IM 回调密钥", hint="留空禁用 IM 审批回调端点", component="hidden", order=120),
    )
    im_callback_skew_seconds = ConfigItem(
        default_value=300,
        data_type=int,
        ui=ConfigItemUI(label="IM 回调时间窗(秒)", component="hidden", order=130),
    )


class plugin(_BaseConfigGroup):
    """插件热重载与动态数据库迁移配置分组。"""

    hot_reload_enabled = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="插件自动热重载",
            hint="开启后系统会在未启用 Django 自动重载时检测已启用插件文件变化，并只重载对应插件实例",
            component="switch",
            order=10,
        ),
    )
    hot_reload_poll_interval_seconds = ConfigItem(
        default_value=2,
        data_type=int,
        ui=ConfigItemUI(
            label="插件热重载扫描间隔(秒)",
            hint="后台检查已启用插件文件变化的间隔",
            component="slider",
            component_props={"min": 1, "max": 30, "step": 1},
            order=20,
        ),
    )
    hot_reload_debounce_seconds = ConfigItem(
        default_value=1,
        data_type=int,
        ui=ConfigItemUI(
            label="插件热重载防抖时间(秒)",
            hint="同一插件两次自动热重载之间的最小间隔",
            component="slider",
            component_props={"min": 1, "max": 30, "step": 1},
            order=30,
        ),
    )
    database_migration_timeout_seconds = ConfigItem(
        default_value=30,
        data_type=int,
        ui=ConfigItemUI(
            label="插件数据库迁移超时(秒)",
            hint="插件加载或热重载时自动同步动态数据表的最长等待时间",
            component="slider",
            component_props={"min": 1, "max": 600, "step": 1},
            order=40,
        ),
    )
    auto_generate_migrations_enabled = ConfigItem(
        default_value=True,
        data_type=bool,
        ui=ConfigItemUI(
            label="自动生成插件迁移文件",
            hint="插件动态模型变化时生成 backend/plugin_migrations 下的迁移记录文件",
            component="switch",
            order=50,
        ),
    )


DEFAULT_SCREEN_LAYOUT = json.dumps(
    {
        "stat_cards": [
            "total_count",
            "on_line_count",
            "warning_count",
            "monitor_site_count",
            "open_incident_count",
            "account_count",
        ],
        "panels": [
            "host_status",
            "cpu",
            "alarm_trend",
            "memory",
            "network",
            "average_load",
            "disk",
            "cpu_trend",
            "memory_trend",
            "network_trend",
            "disk_io_trend",
            "load_trend",
            "events",
            "audit",
            "cluster",
            "heatmap",
            "arch",
        ],
    },
    ensure_ascii=False,
    separators=(",", ":"),
)


# 设置中心导航契约：由后端声明展示分组、标题、标题 i18n 键与顺序，
# getSettingSchema 下发，前端按 title_key 优先渲染（缺失键时回退中文标题），
# 不做任何分组推断。
# - sections 引用上方定义的配置段；每个元素是 (段键, 面板块标题, 块标题 i18n 键)，
#   多段聚合为一个导航项时按块标题分块渲染。
# - 新增配置段时必须在此登记，未登记的段会作为独立分组追加在末尾（保证不丢失）。
# - plugin.<插件 ID> 段由 getSettingSchema 依据领域归属并入对应系统分组
#   （内置认证适配器归入 login_security，消息渠道归入 message），
#   其余插件设置合成"插件配置"导航组，不在此声明。
SETTING_NAV_GROUPS = [
    {
        "key": "base",
        "title": "基础设置",
        "title_key": "settings.nav.base",
        "order": 10,
        "sections": [{"key": "base", "title": "基础设置", "title_key": "settings.nav.base"}],
    },
    {
        "key": "login_security",
        "title": "账户与安全",
        "title_key": "settings.nav.loginSecurity",
        "order": 20,
        "sections": [
            {"key": "security", "title": "账户保护", "title_key": "settings.nav.accountProtection"},
            {"key": "two_factor", "title": "二次验证", "title_key": "settings.nav.twoFactor"},
            {"key": "captcha", "title": "登录验证码", "title_key": "settings.nav.loginCaptcha"},
            {"key": "oauth2", "title": "第三方登录", "title_key": "settings.nav.thirdPartyLogin"},
        ],
    },
    {
        "key": "approval",
        "title": "审批与确认",
        "title_key": "settings.nav.approval",
        "order": 40,
        "sections": [
            {"key": "approval", "title": "审批设置", "title_key": "settings.nav.approval"},
            {"key": "guard", "title": "审批与确认", "title_key": "settings.nav.guard"},
        ],
    },
    {
        "key": "message",
        "title": "消息通知",
        "title_key": "settings.nav.message",
        "order": 30,
        "sections": [{"key": "message", "title": "消息设置", "title_key": "settings.nav.message"}],
    },
    {
        "key": "node_ops",
        "title": "显示与节点观测",
        "title_key": "settings.nav.nodeOps",
        "order": 70,
        "sections": [
            {"key": "node", "title": "节点全局", "title_key": "settings.nav.nodeGlobal"},
            {"key": "node_default_alarm_setting", "title": "节点默认告警", "title_key": "settings.nav.nodeDefaultAlarm"},
            {"key": "node_usage", "title": "节点数据", "title_key": "settings.nav.nodeUsage"},
            {"key": "gpu_alert", "title": "GPU 告警", "title_key": "settings.nav.gpuAlert"},
            {"key": "terminal_audit", "title": "终端审计", "title_key": "settings.nav.terminalAudit"},
        ],
    },
    {
        "key": "editor_assist",
        "title": "AI 与编辑器",
        "title_key": "settings.nav.editorAssist",
        "order": 50,
        "sections": [{"key": "editor_assist", "title": "编辑器辅助", "title_key": "settings.nav.editorAssist"}],
    },
    {
        "key": "runtime_resources",
        "title": "运行与资源",
        "title_key": "settings.nav.runtimeResources",
        "order": 60,
        "sections": [
            {"key": "storage", "title": "存储治理", "title_key": "settings.nav.storage"},
            {"key": "disk_management", "title": "磁盘管理", "title_key": "settings.nav.diskManagement"},
        ],
    },
    {
        "key": "screen",
        "title": "大屏配置",
        "title_key": "settings.nav.screen",
        "order": 70,
        "sections": [{"key": "screen", "title": "大屏配置", "title_key": "settings.nav.screen"}],
    },
    {
        "key": "plugin",
        "title": "插件与配置",
        "title_key": "settings.nav.plugin",
        "order": 90,
        "sections": [{"key": "plugin", "title": "插件运行设置", "title_key": "settings.nav.plugin"}],
    },
]

# 未登记段在导航中的起始顺序（排在全部已登记分组之后）
SETTING_NAV_FALLBACK_ORDER_BASE = 200


class editor_assist(_BaseConfigGroup):
    """代码编辑器的 AI 行内补全配置。

    补全会把编辑器当前上下文（命令、配置片段）发给所选的 LLM 供应商，
    因此默认关闭，必须由管理员显式开启并选择供应商与模型。
    """

    enable = ConfigItem(
        default_value=False,
        data_type=bool,
        ui=ConfigItemUI(
            label="启用 AI 行内补全",
            hint="开启后会将编辑器上下文发给所选模型以提供补全",
            component="switch",
            order=10,
        ),
    )
    connector = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(
            label="补全使用的供应商",
            hint="留空则使用默认供应商；建议为补全单独选择低延迟模型",
            component="select",
            component_props={
                # 键名必须与 setting_layout.vue 的 RemoteOptionsConfig 一致：
                # 渲染器只认 url / items_path / value_field / label_fields。
                # 历史上这里写的是 api / path / value_key / title_key，导致
                # 下拉恒为空（前端从不发请求）。
                # label_fields 会被前端用 " / " 拼接展示，title 已含状态后缀，
                # 声明多个字段会把同一个名字重复渲染成「自有中转 / 自有中转」。
                "remote_options": {
                    "url": "/api/llm/providers",
                    "items_path": "options",
                    "value_field": "value",
                    "label_fields": ["title"],
                },
            },
            visible_if={"editor_assist.enable": True},
            order=20,
        ),
    )
    model = ConfigItem(
        default_value="",
        data_type=str,
        ui=ConfigItemUI(
            label="补全使用的模型",
            hint="留空则使用连接器的默认模型；先选择供应商，此处展示其已启用模型目录",
            component="select",
            component_props={
                "remote_options": {
                    "url": "/api/llm/providers/models",
                    "items_path": "options",
                    "value_field": "value",
                    "label_fields": ["title"],
                    # 值为 schema 复合键时，前端解析为该字段的当前值：
                    # 供应商变化时联动刷新模型列表（与 terminal_audit 同契约）。
                    "params": {"provider_key": "editor_assist.connector"},
                },
            },
            visible_if={"editor_assist.enable": True},
            order=30,
        ),
    )
    thinking_mode = ConfigItem(
        default_value="auto",
        data_type=str,
        ui=ConfigItemUI(
            label="思考模式",
            hint="控制推理深度；部分国产模型仅支持关闭与默认",
            component="select",
            options=[
                {"title": "跟随模型默认 (auto)", "value": "auto"},
                {"title": "关闭思考 (off)", "value": "off"},
                {"title": "低 (low)", "value": "low"},
                {"title": "中 (medium)", "value": "medium"},
                {"title": "高 (high)", "value": "high"},
                {"title": "极高 (xhigh)", "value": "xhigh"},
            ],
            visible_if={"editor_assist.enable": True},
            order=35,
        ),
    )
    timeout_s = ConfigItem(
        default_value=3.0,
        data_type=float,
        ui=ConfigItemUI(
            label="补全超时(秒)",
            hint="超时后静默放弃本次补全，不打扰输入（0.5-10 秒）",
            component="slider",
            component_props={"min": 0.5, "max": 10, "step": 0.25},
            visible_if={"editor_assist.enable": True},
            order=40,
        ),
    )
    max_prefix_lines = ConfigItem(
        default_value=60,
        data_type=int,
        ui=ConfigItemUI(
            label="上下文最大行数",
            hint="发送给模型的光标前文本上限，用于控制延迟与费用",
            component="slider",
            component_props={"min": 10, "max": 200, "step": 10},
            visible_if={"editor_assist.enable": True},
            order=50,
        ),
    )
    debounce_s = ConfigItem(
        default_value=0.35,
        data_type=float,
        ui=ConfigItemUI(
            label="触发延迟(秒)",
            hint="停止输入后的等待时间，避免频繁请求（0.1-2 秒）",
            component="slider",
            component_props={"min": 0.1, "max": 2, "step": 0.05},
            visible_if={"editor_assist.enable": True},
            order=60,
        ),
    )


class screen(_BaseConfigGroup):
    """数据大屏布局配置分组。"""

    layout = ConfigItem(
        default_value=DEFAULT_SCREEN_LAYOUT,
        data_type=str,
        ui=ConfigItemUI(label="大屏布局配置", component="textarea", order=10),
    )


class Config:
    """聚合全部宿主配置分组的根容器。"""

    base = None
    security = None
    two_factor = None
    captcha = None
    oauth2 = None
    node = None
    node_usage = None
    storage = None
    disk_management = None
    node_default_alarm_setting = None
    gpu_alert = None
    message = None
    terminal_audit = None
    approval = None
    guard = None
    plugin = None
    screen = None

    def __init__(self):
        """实例化全部声明的配置分组。"""
        self.base = base()
        self.security = security()
        self.two_factor = two_factor()
        self.captcha = captcha()
        self.oauth2 = oauth2()
        self.node = node()
        self.node_usage = node_usage()
        self.storage = storage()
        self.disk_management = disk_management()
        self.node_default_alarm_setting = node_default_alarm_setting()
        self.gpu_alert = gpu_alert()
        self.message = message()
        self.terminal_audit = terminal_audit()
        self.approval = approval()
        self.guard = guard()
        self.plugin = plugin()
        self.editor_assist = editor_assist()
        self.screen = screen()

    def get_item(self, path: str) -> ConfigItem:
        """按点分 ``section.field`` 路径获取 ``ConfigItem``。

        Args:
            path: 恰好包含两段的点分配置路径。

        Returns:
            匹配的 ``ConfigItem`` 实例。

        Raises:
            ValueError: ``path`` 不是两段点分格式时抛出。
            KeyError: 目标分组或配置项不存在时抛出。
        """
        parts = path.split(".")
        if len(parts) != 2:
            raise ValueError(f"Invalid config path: {path}")
        section = getattr(self, parts[0], None)
        if section is None:
            raise KeyError(f"Config section '{parts[0]}' not found")
        item = getattr(section, parts[1], None)
        if not isinstance(item, ConfigItem):
            raise KeyError(f"Config item '{parts[1]}' not found in section '{parts[0]}'")
        return item

    def iter_sections(self):
        """返回有序的 ``(section_name, group)`` 元组。

        Returns:
            包含全部分组名称与分组实例的元组。
        """
        return (
            ("base", self.base),
            ("security", self.security),
            ("two_factor", self.two_factor),
            ("captcha", self.captcha),
            ("oauth2", self.oauth2),
            ("node", self.node),
            ("node_usage", self.node_usage),
            ("storage", self.storage),
            ("disk_management", self.disk_management),
            ("node_default_alarm_setting", self.node_default_alarm_setting),
            ("gpu_alert", self.gpu_alert),
            ("message", self.message),
            ("terminal_audit", self.terminal_audit),
            ("approval", self.approval),
            ("guard", self.guard),
            ("plugin", self.plugin),
            ("editor_assist", self.editor_assist),
            ("screen", self.screen),
        )

    def to_dict(self):
        """将全部分组配置导出为纯值的嵌套字典。

        Returns:
            映射分组名到 ``{字段名: 当前值}`` 的嵌套字典。
        """
        result = {}
        for section_name in dir(self):
            if section_name.startswith("_"):
                continue
            section = getattr(self, section_name)
            if not isinstance(section, _BaseConfigGroup):
                continue
            section_dict = {}
            for item_name in dir(section):
                if item_name.startswith("_"):
                    continue
                item = getattr(section, item_name)
                if isinstance(item, ConfigItem):
                    section_dict[item_name] = item.value
            result[section_name] = section_dict
        return result

    def to_full_dict(self):
        """导出全部分组配置及其类型、校验规则、时间戳和 UI schema。

        Returns:
            映射分组名到配置项元数据字典的嵌套字典。
        """
        result = {}
        for section_name in dir(self):
            if section_name.startswith("_"):
                continue
            section = getattr(self, section_name)
            if not isinstance(section, _BaseConfigGroup):
                continue
            section_dict = {}
            for item_name in dir(section):
                if item_name.startswith("_"):
                    continue
                item = getattr(section, item_name)
                if isinstance(item, ConfigItem):
                    section_dict[item_name] = {
                        "value": item.value,
                        "data_type": item.data_type.__name__,
                        "verify": item.verify,
                        "use_verify": item.use_verify,
                        "last_modified_time": item.last_modified_time.isoformat() if item.last_modified_time else None,
                        "ui": item.ui.to_json_dict(section_name, item_name),
                    }
            result[section_name] = section_dict
        return result


config = Config
