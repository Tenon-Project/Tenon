from copy import deepcopy
from django.db import transaction
from django.apps import apps

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.install.api.install_state import InstallationStateUnavailable, is_system_installed
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import PERM_CHANGE_SETTINGS
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.apps.setting.models import Settings
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_PARAMS_INCOMPLETE, MSG_SETTING_ITEM_BLOCKED, MSG_SETTING_OTP_REQUIRED, MSG_SETTING_VALIDATION_FAILED
from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request
from src.apps.setting.util.Config import loadConfig, saveConfig
from src.apps.setting.entity.Config import (
    SETTING_NAV_FALLBACK_ORDER_BASE,
    SETTING_NAV_GROUPS,
    Config,
    ConfigItem,
    _BaseConfigGroup,
)
from src.apps.plugin.core.definitions import (
    _update_plugin_settings_atomic,
    get_plugin_settings_schema,
    get_plugin_settings_values,
    validate_plugin_setting_updates,
)
from src.apps.message.channels import (
    get_message_channel_options,
    sanitize_message_channel_ids,
)
from src.apps.core.config.registry import is_sensitive as is_registered_sensitive_config

app_setting = apps.get_app_config("setting")

BLOCKED_SETTINGS: set[str] = set()

REQUIRE_OTP_SETTINGS = {
    'security.force_otp_bind',
    'security.password_level',
    'security.login_error_count',
    'security.login_expiry',
    # Guard 策略与后端选择属于提权面，修改必须完成二次验证。
    'guard.preset',
    'guard.agent_risk_bump',
    'guard.approval_backend',
    'guard.approval_backend_by_kind',
    'guard.im_callback_secret',
}


def _get_readonly_settings() -> set:
    """返回 Config schema 中标记为只读的完整设置键集合。

    Returns:
        ``ui.readonly=True`` 的 ``section.field`` 点分键集合。
    """
    config = Config()
    readonly_keys = set()
    for section_name in dir(config):
        if section_name.startswith("_"):
            continue
        section = getattr(config, section_name)
        if not isinstance(section, _BaseConfigGroup):
            continue
        for item_name in dir(section):
            if item_name.startswith("_"):
                continue
            item = getattr(section, item_name)
            if isinstance(item, ConfigItem) and item.ui.readonly:
                readonly_keys.add(f"{section_name}.{item_name}")
    return readonly_keys


def _get_current_config_item(section_key, key):
    """从当前内存中的 Config 实体查找指定配置项。

    Args:
        section_key: 配置分组名称。
        key: 分组内的配置项字段名。

    Returns:
        匹配的 ``ConfigItem`` 实例；未找到时返回 ``None``。
    """
    current_config = _get_config_entity()
    section = getattr(current_config, section_key, None)
    if section is None:
        return None
    item = getattr(section, key, None)
    if isinstance(item, ConfigItem):
        return item
    return None


def _get_config_entity():
    """获取缓存的 Config 实体，若缺失则从数据库加载。

    Returns:
        当前生效的 ``Config`` 实体实例。
    """
    config = app_setting.get_config_entity()
    if config is not None:
        return config

    config = loadConfig()
    app_setting.update_config(config)
    return config


def _setting_value_changed(section_key, key, incoming_value):
    """判断传入设置值是否与已存储值或默认值不同。

    Args:
        section_key: 配置分组名称。
        key: 分组内的配置项字段名。
        incoming_value: 提交的新配置值。

    Returns:
        若与数据库记录或配置默认值不同则返回 ``True``。
    """
    row = Settings.objects.filter(key=f"{section_key}.{key}").first()
    if row is not None:
        return str(incoming_value) != str(row.value)

    item = _get_current_config_item(section_key, key)
    if isinstance(item, ConfigItem):
        return str(incoming_value) != str(item.value)
    return bool(incoming_value)


def _preserve_blocked_settings(config):
    """将受保护设置项的数据库旧值恢复到 Config 实例上。

    Args:
        config: 保存前需要保护的 ``Config`` 实例。
    """
    # 一次取出全部受保护键，避免在循环里逐条查库
    blocked_keys = list(BLOCKED_SETTINGS)
    if not blocked_keys:
        return
    rows = {row.key: row for row in Settings.objects.filter(key__in=blocked_keys)}
    for full_key in blocked_keys:
        section_key, key = full_key.split(".", 1)
        section = getattr(config, section_key, None)
        if section is None:
            continue
        item = getattr(section, key, None)
        if not isinstance(item, ConfigItem):
            continue
        row = rows.get(full_key)
        if row is None:
            continue
        try:
            value = Settings.cast_to_type(row.value, item.data_type)
        except Exception as e:
            Log.warning(f"保留受保护设置旧值时类型转换失败: key={full_key} error={e}")
            value = row.value
        item.set(value, touch=False)


# 敏感设置字段名（密码、密钥、令牌等），在 GET 响应中自动脱敏
_SENSITIVE_FIELD_KEYWORDS = ('password', 'secret', 'token', 'api_key', 'apikey', 'private_key')


def _is_sensitive_field(section_name: str, item_name: str) -> bool:
    """按配置注册表与字段 UI 定义判断设置项是否需要脱敏。

    Args:
        section_name: 配置分组名称。
        item_name: 分组内的配置项字段名。

    Returns:
        若该设置值必须在 API 响应中脱敏则返回 ``True``。
    """
    full_key = f"{section_name}.{item_name}"
    if is_registered_sensitive_config(full_key):
        return True

    item = _get_current_config_item(section_name, item_name)
    if isinstance(item, ConfigItem):
        component = str(item.ui.component or '').strip().lower() if item.ui else ''
        if component and component != 'password':
            return False

    key_lower = full_key.lower()
    return any(kw in key_lower for kw in _SENSITIVE_FIELD_KEYWORDS)


@api_permission(PERM_CHANGE_SETTINGS)
def getSetting(req):
    """返回当前全部系统与插件设置，敏感值自动脱敏。

    Args:
        req: 传入的 DRF/Django 请求对象。

    Returns:
        包含按分组组织的设置值的成功响应。
    """
    config = _get_config_entity()
    result = {}
    for section_name in dir(config):
        if section_name.startswith("_"):
            continue
        section = getattr(config, section_name)
        if not isinstance(section, _BaseConfigGroup):
            continue
        section_dict = {}
        for item_name in dir(section):
            if item_name.startswith("_"):
                continue
            item = getattr(section, item_name)
            if isinstance(item, ConfigItem):
                if _is_sensitive_field(section_name, item_name) and item.value:
                    section_dict[item_name] = "********"
                else:
                    section_dict[item_name] = item.value
        if section_dict:
            result[section_name] = section_dict
    if "message" in result and "message_send_type" in result["message"]:
        result["message"]["message_send_type"] = sanitize_message_channel_ids(
            result["message"]["message_send_type"]
        )
    result.update(get_plugin_settings_values())
    return api_success(data=result)


def _domain_nav_anchor(section_key: str):
    """返回领域适配器插件应归并到的宿主导航组及锚点子段；其余返回 None。

    Args:
        section_key: 设置段键（如 ``plugin.2fa-totp``）。

    Returns:
        领域适配器插件对应的 ``(group_key, after_section)`` 元组，否则返回 ``None``。
    """
    if not section_key.startswith('plugin.'):
        return None
    plugin_id = section_key.removeprefix('plugin.')
    if plugin_id == '2fa-totp' or plugin_id.startswith('2fa-') or plugin_id.startswith('auth-'):
        return ('login_security', 'two_factor')
    if plugin_id.startswith('captcha-'):
        return ('login_security', 'captcha')
    if plugin_id.startswith('oauth2-'):
        return ('login_security', 'oauth2')
    if plugin_id.startswith('message-'):
        return ('message', 'message')
    return None


def build_settings_navigation(sections):
    """依据后端导航契约（``SETTING_NAV_GROUPS``）构建设置中心导航。

    宿主段按契约分组排序，组内仅保留 schema 中实际存在的段；契约未登记的
    宿主段作为独立分组追加在末尾（提示开发者补登记，同时保证不丢失）。
    内置认证与消息渠道适配器插件（``2fa-*`` / ``auth-*`` / ``captcha-*`` /
    ``oauth2-*`` / ``message-*``）按领域归并入对应系统分组，其余 ``plugin.*``
    段统一合成"插件配置"导航组，段标题取插件显示名。

    Args:
        sections: 完整设置段 schema（宿主段 + ``plugin.*`` 段）。

    Returns:
        导航分组列表，每项包含 ``key``、``title``、``title_key``、``order`` 与 ``sections``。
    """
    host_keys = [key for key in sections if not key.startswith('plugin.')]
    host_key_set = set(host_keys)
    # 先按领域锚点归类适配器插件设置段
    domain_adapters: dict[str, dict[str, list[dict]]] = {}
    third_party_plugin_keys = []
    for section_key in sections:
        if not section_key.startswith('plugin.'):
            continue
        anchor = _domain_nav_anchor(section_key)
        if anchor is None:
            third_party_plugin_keys.append(section_key)
            continue
        group_key, after_section = anchor
        plugin_title, plugin_title_key = _plugin_section_title(sections, section_key)
        domain_adapters.setdefault(group_key, {}).setdefault(after_section, []).append({
            "key": section_key,
            "title": plugin_title,
            "title_key": plugin_title_key,
        })

    navigation = []
    covered = set()
    for group in SETTING_NAV_GROUPS:
        group_adapters = domain_adapters.get(group["key"], {})
        group_sections = []
        appended_anchors = set()
        for section in group.get('sections', []):
            sec_key = section["key"]
            if sec_key in host_key_set:
                group_sections.append({
                    "key": sec_key,
                    "title": section["title"],
                    "title_key": section.get("title_key", ""),
                })
                covered.add(sec_key)
            if sec_key in group_adapters:
                group_sections.extend(sorted(group_adapters[sec_key], key=lambda item: item["key"]))
                appended_anchors.add(sec_key)
        # 若声明的锚点段缺失，兜底追加到该组末尾以免丢失
        for anchor_key, entries in group_adapters.items():
            if anchor_key not in appended_anchors:
                group_sections.extend(sorted(entries, key=lambda item: item["key"]))
        if not group_sections:
            continue
        navigation.append({
            "key": group["key"],
            "title": group["title"],
            "title_key": group.get("title_key", ""),
            "order": group["order"],
            "sections": group_sections,
        })
    for index, section_key in enumerate(host_keys):
        if section_key in covered:
            continue
        navigation.append({
            "key": section_key,
            "title": section_key,
            "title_key": "",
            "order": SETTING_NAV_FALLBACK_ORDER_BASE + index,
            "sections": [{"key": section_key, "title": section_key, "title_key": ""}],
        })
    navigation.sort(key=lambda group: (group["order"], group["key"]))

    plugin_group_sections = []
    for section_key in third_party_plugin_keys:
        plugin_title, plugin_title_key = _plugin_section_title(sections, section_key)
        plugin_group_sections.append({
            "key": section_key,
            "title": plugin_title,
            # 插件显示名走插件语言包（plugin.<id>.name），缺失时前端回退 title
            "title_key": plugin_title_key,
        })
    if plugin_group_sections:
        navigation.append({
            "key": "plugin_configs",
            "title": "插件配置",
            "title_key": "settings.nav.pluginConfigs",
            "order": SETTING_NAV_FALLBACK_ORDER_BASE,
            "sections": plugin_group_sections,
        })
        navigation.sort(key=lambda group: (group["order"], group["key"]))
    return navigation


def _plugin_section_title(sections, section_key):
    """从插件设置段的字段元数据取插件显示名及其 i18n 键。

    Args:
        sections: 完整设置段 schema 字典。
        section_key: 插件设置段键（``plugin.<plugin_id>``）。

    Returns:
        ``(中文回退标题, title_key)`` 元组；``title_key`` 固定为插件语言包的
        ``plugin.<插件 ID>.name``，由前端按当前语言渲染。
    """
    plugin_id = section_key.removeprefix('plugin.')
    section_fields = sections.get(section_key) or {}
    for field_meta in section_fields.values():
        plugin_name = field_meta.get('plugin_name')
        if plugin_name:
            return str(plugin_name), f'plugin.{plugin_id}.name'
        break
    return section_key, ''


@api_permission(PERM_CHANGE_SETTINGS)
def getSettingSchema(req):
    """返回完整设置项 schema 及后端声明的导航分组契约。

    Args:
        req: 传入的 DRF/Django 请求对象。

    Returns:
        包含 ``sections`` 与 ``navigation`` 的成功响应。
    """
    config = loadConfig()
    app_setting.update_config(config)
    result = {}
    for section_name in dir(config):
        if section_name.startswith("_"):
            continue
        section = getattr(config, section_name)
        if not isinstance(section, _BaseConfigGroup):
            continue
        section_dict = {}
        for item_name in dir(section):
            if item_name.startswith("_"):
                continue
            item = getattr(section, item_name)
            if isinstance(item, ConfigItem):
                ui = item.ui.to_json_dict(section_name, item_name)
                if section_name == "message" and item_name == "message_send_type":
                    ui["options"] = get_message_channel_options()
                    ui.setdefault("component_props", {})
                    ui["component_props"].update({
                        "multiple": True,
                        "chips": True,
                        "closable-chips": True,
                    })
                section_dict[item_name] = {
                    "value": "********" if _is_sensitive_field(section_name, item_name) and item.value else item.value,
                    "default_value": item.default_value,
                    "data_type": item.data_type.__name__ if hasattr(item.data_type, '__name__') else str(item.data_type),
                    "verify": item.verify,
                    "use_verify": item.use_verify,
                    "ui": ui,
                }
        # 字段输出顺序按声明的 ui.order 排：dir() 是字母序，直接迭代会让
        # enable 这类字母序靠前的开关被夹进下游字段中间（编辑器辅助段实测）。
        result[section_name] = dict(
            sorted(section_dict.items(), key=lambda kv: (int(kv[1]["ui"].get("order") or 0), kv[0]))
        )
    result.update(get_plugin_settings_schema())
    # 渲染契约由后端下发：sections 为段 schema，navigation 为导航分组
    # （分组键、标题、顺序、组内分块），前端不做任何分组推断。
    return api_success(data={
        "sections": result,
        "navigation": build_settings_navigation(result),
    })


@api_permission(PERM_CHANGE_SETTINGS)
def editSetting(req):
    """校验并原子保存核心与插件设置更新。

    Args:
        req: 包含 ``validated_data`` 的 DRF/Django 请求对象。

    Returns:
        成功时返回更新后的设置响应；遇到禁止项、缺少 OTP 或校验失败时返回错误响应。
    """
    req_json = req.validated_data

    all_blocked = BLOCKED_SETTINGS | _get_readonly_settings()

    # 先把受影响的 Settings 行一次性读出，供下方逐键比对
    candidate_keys = []
    for section_key, section_data in req_json.items():
        if str(section_key).startswith('plugin.'):
            continue
        if isinstance(section_data, dict):
            for key in section_data.keys():
                candidate_keys.append(f"{section_key}.{key}")
    settings_map = {}
    if candidate_keys:
        settings_map = {
            row.key: row
            for row in Settings.objects.filter(key__in=candidate_keys)
        }

    for section_key, section_data in req_json.items():
        if str(section_key).startswith('plugin.'):
            continue
        if isinstance(section_data, dict):
            for key in section_data.keys():
                full_key = f"{section_key}.{key}"
                if full_key in all_blocked:
                    # 用上面预读的行判断值是否真的变化，避免再查一次库
                    incoming_value = section_data.get(key)
                    row = settings_map.get(full_key)
                    changed = False
                    if row is not None:
                        changed = str(incoming_value) != str(row.value)
                    else:
                        item = _get_current_config_item(section_key, key)
                        if isinstance(item, ConfigItem):
                            changed = str(incoming_value) != str(item.value)
                        else:
                            changed = bool(incoming_value)
                    if changed:
                        return api_fail(
                            message=i18n_text(MSG_SETTING_ITEM_BLOCKED, fallback=f"配置项 {key} 不允许通过此接口修改", setting_key=key),
                            http_status=403,
                        )

    # OTP 仅在敏感键的值「实际变更」时触发：前端整量提交既有设置，
    # 按存在性判定会让纯插件/非敏感配置的保存也被 OTP 拦截。
    # 复用上方预读的 settings_map（已覆盖 payload 中全部非插件键）。
    has_sensitive_change = False
    for section_key, section_data in req_json.items():
        if str(section_key).startswith('plugin.'):
            continue
        if isinstance(section_data, dict):
            for key in section_data.keys():
                full_key = f"{section_key}.{key}"
                if full_key not in REQUIRE_OTP_SETTINGS:
                    continue
                # 与上方 blocked 判定同一口径：预读行比对，缺失时回落 config 默认值
                incoming_value = section_data.get(key)
                row = settings_map.get(full_key)
                if row is not None:
                    changed = str(incoming_value) != str(row.value)
                else:
                    item = _get_current_config_item(section_key, key)
                    if isinstance(item, ConfigItem):
                        changed = str(incoming_value) != str(item.value)
                    else:
                        changed = bool(incoming_value)
                if changed:
                    has_sensitive_change = True
                    break
        if has_sensitive_change:
            break

    if has_sensitive_change:
        from src.apps.auth.utils.otpUtils import verify_otp_for_request
        # 允许命中信任窗：连续调整多项安全设置时不必反复输码。窗口由用户
        # 在验证时显式选择时长，上限受同一安全设置约束。
        #
        # `trust_seconds` 必须传下去：否则校验通过后**不会登记窗口**，用户
        # 每次都输码，而"信任窗"只对先做过 Agent 审批的用户生效（实测确认）。
        if not verify_otp_for_request(
            req, req_json.get('code'),
            allow_trust_window=True,
            trust_seconds=req_json.get("trust_seconds"),
        ):
            return api_fail(message=i18n_text(MSG_SETTING_OTP_REQUIRED, fallback="敏感配置修改需要 OTP 验证"), http_status=403)

    uid = get_user_id_from_request(req)
    user = get_user_by_id(uid)

    current_config = _get_config_entity()
    # 记录对象存储本地根目录的旧值：切换后读路径要回退到旧根才能读到既有对象。
    previous_object_root = str(
        getattr(getattr(current_config, "storage", None), "object_local_root", "") or ""
    )

    core_settings = {k: v for k, v in req_json.items() if not str(k).startswith('plugin.')}

    from src.apps.setting.util.Config import dictToConfig
    validated_config, validation_errors = dictToConfig(core_settings)

    if validation_errors:
        return api_fail(
            message=i18n_text(MSG_SETTING_VALIDATION_FAILED, fallback="配置校验失败"),
            code="CONFIG_VALIDATION_ERROR",
            errors=[e.to_dict() for e in validation_errors],
        )

    new_config = deepcopy(current_config)
    _preserve_blocked_settings(new_config)

    for section_key, section_data in core_settings.items():
        if not hasattr(new_config, section_key):
            continue
        section = getattr(new_config, section_key)
        if not isinstance(section_data, dict):
            continue
        for key, value in section_data.items():
            if not hasattr(section, key):
                continue
            item = getattr(section, key)
            if isinstance(item, ConfigItem):
                validated_section = getattr(validated_config, section_key, None)
                if validated_section:
                    validated_item = getattr(validated_section, key, None)
                    if isinstance(validated_item, ConfigItem):
                        item.set(validated_item.value)
                        continue
                item.set(value)

    try:
        # 插件声明的动态验证可能调用其已授权公共 Port，必须发生在数据库
        # 事务之外；验证通过后才原子保存 Core 与插件设置。
        validate_plugin_setting_updates(req_json, user=user)
        with transaction.atomic():
            saved_config = saveConfig(new_config)
            plugin_changed = _update_plugin_settings_atomic(req_json, user=user)
            # 进程内配置缓存必须在事务提交后刷新：若插件设置写入失败回滚，
            # 提前更新会让进程持有未提交的脏配置。
            transaction.on_commit(lambda cfg=saved_config: app_setting.update_config(cfg))
            # 本地对象根目录变更后记下旧根：读路径按"当前根 → 旧根 → env 根"
            # 回退，避免切根后已存在的对象表现为消失。
            new_object_root = str(
                getattr(getattr(saved_config, "storage", None), "object_local_root", "") or ""
            )
            if new_object_root != previous_object_root:
                from src.apps.s3_storage.local_backend import record_previous_root

                transaction.on_commit(
                    lambda prev=previous_object_root: record_previous_root(prev),
                )
        default_audit_publisher.write_system_log(1, "系统设置", f"用户{user.userName}(uid: {user.id})更新了设置")
        # 事务提交后发布插件配置变更事件，触发插件 on_setting_changed 回调
        if plugin_changed:
            try:
                from src.apps.plugin.core.manager import plugin_manager
                plugin_manager.event_bus.publish_sync('system.setting_changed', {
                    'changed': plugin_changed,
                })
            except Exception as e:
                Log.warning(f'发布插件配置变更事件失败: {e}')
    except ValueError as e:
        return api_fail(
            message=i18n_text(MSG_SETTING_VALIDATION_FAILED, fallback=str(e), detail=str(e)),
        )

    return getSetting(req)


def getPageConfig(req):
    """返回前端启动所需的公开引导配置。

    Args:
        req: 传入的 DRF/Django 请求对象。

    Returns:
        包含安装状态、站点名、OTP 与邮件配置标记的成功响应；无法确认安装状态时返回 503。
    """
    try:
        installed = is_system_installed()
    except InstallationStateUnavailable:
        return api_fail(message='暂时无法确认安装状态，请稍后重试', code='INSTALL_STATE_UNAVAILABLE', http_status=503)
    config = loadConfig()
    app_setting.update_config(config)
    email_configured = False
    try:
        email_configured = bool(config.message.email_host)
    except Exception as e:
        Log.warning(f"读取页面配置邮件状态失败: {e}")
    return api_success(data={
        "installed": installed,
        "webSite_name": config.base.website_name,
        "forceOTP_Bind": config.security.force_otp_bind,
        "email_configured": email_configured,
    })


def _check_component(name: str) -> dict:
    """检查单个环境组件的健康状态。

    Args:
        name: 组件名称（``database``、``redis``、``s3`` 或 ``tdengine``）。

    Returns:
        包含 ``name``、``status`` 与 ``detail`` 的状态字典。
    """
    result = {"name": name, "status": "ok", "detail": ""}
    try:
        if name == "database":
            from django.db import connections
            connections['default'].ensure_connection()
            result["detail"] = "数据库连接正常"
        elif name == "redis":
            from django.core.cache import cache
            cache.set("_health_check", "1", 10)
            if cache.get("_health_check") == "1":
                result["detail"] = "Redis 连接正常"
            else:
                result["status"] = "fail"
                result["detail"] = "Redis 读写异常"
        elif name == "s3":
            from src.apps.s3_storage import state as s3_state

            if not s3_state.is_s3_configured():
                # 未配置即本地文件系统模式：合法运行形态，不视为故障。
                result["detail"] = "未配置 S3 存储（本地文件系统模式）"
            else:
                from src.util.s3Utils import get_s3_client, get_s3_bucket
                client = get_s3_client()
                client.bucket_exists(get_s3_bucket())
                result["detail"] = "S3存储 连接正常"
        elif name == "tdengine":
            from src.apps.tdengine import degradation

            if not degradation.is_tdengine_enabled():
                # 未配置即主库模式：遥测写降级表，合法运行形态。
                result["detail"] = "未配置 TDengine（遥测主库模式）"
            else:
                from src.apps.tdengine.query import TDengineQuery
                if not TDengineQuery.check_connection():
                    raise RuntimeError("TDengine 连接失败")
                result["detail"] = "TDengine 连接正常"
        else:
            result["status"] = "unknown"
            result["detail"] = f"未知组件: {name}"
    except Exception as e:
        # 原始异常可能包含内部主机、端口或驱动细节：只落日志，响应返回中性描述。
        Log.warning(f"环境组件 {name} 检查失败: {e}")
        result["status"] = "fail"
        result["detail"] = f"{name} 检查失败，请查看服务端日志"
    return result


@api_permission(PERM_CHANGE_SETTINGS)
def checkEnvironment(req):
    """检查必需与可选环境组件的运行状态。

    Args:
        req: 传入的 DRF/Django 请求对象。

    Returns:
        包含各组件检查结果列表的成功响应。
    """
    components = ["database", "redis", "s3", "tdengine"]
    results = [_check_component(c) for c in components]
    return api_success(data=results)


def installEnvironment(req):
    """处理环境组件安装请求（当前为存根，仅返回提示信息）。

    Args:
        req: 可选包含 ``validated_data`` 的 DRF/Django 请求对象。

    Returns:
        提示需手动配置的成功响应；缺少 ``component`` 时返回错误响应。
    """
    data = getattr(req, 'validated_data', {}) or {}
    component = data.get('component', '')
    if not component:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="缺少 component 参数"))
    Log.info(f"环境组件安装请求: {component}")
    return api_success(data={
        "task_id": f"env_install_{component}",
        "status": "not_supported",
        "detail": f"组件 {component} 的自动安装功能尚未启用，请手动配置",
    })


def getEnvironmentInstallStatus(req, task_id):
    """获取环境组件安装任务状态。

    Args:
        req: 传入的 DRF/Django 请求对象。
        task_id: ``installEnvironment`` 返回的任务标识。

    Returns:
        包含存根完成状态的成功响应。
    """
    return api_success(data={
        "task_id": task_id,
        "status": "completed",
        "progress": 100,
        "detail": "手动配置，无需自动安装",
    })
