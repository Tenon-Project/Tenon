from django.db import transaction
from django.http import HttpRequest

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.node_manager.models import Node_DiskPartition, Node_AlarmSetting
from src.apps.node_manager.utils.nodeUtil import (
    get_node_by_uuid,
    init_node_alarm_setting,
    is_node_available_for_user,
    node_uuid_exists,
)
from src.apps.node_manager.entity.alarm_setting import NETWORK_RATE_UNIT_DEFAULT
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_EDIT_NODE
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import (
    MSG_NODE_ALARM_UPDATED,
    MSG_NODE_NOT_FOUND,
    MSG_NODE_PERMISSION_DENIED,
    MSG_PARAMS_INCOMPLETE,
)
from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request


def _resolve_accessible_node(req: HttpRequest, node_uuid: str):
    if not node_uuid_exists(node_uuid):
        return None, api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"), http_status=404)
    node = get_node_by_uuid(node_uuid)
    user = get_user_by_id(get_user_id_from_request(req))
    if not user or not is_node_available_for_user(user, node):
        return None, api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限访问该节点"),
            code="PERMISSION_DENIED",
            http_status=403,
        )
    return node, None


def get_disk_partition_list(req: HttpRequest, node_uuid=None):
    """获取节点磁盘分区列表"""
    if node_uuid is None:
        req_json = req.validated_data
        node_uuid = req_json['node_uuid']
    if node_uuid is None:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "节点信息", f"获取节点{node.name}(uuid:{node.uuid})磁盘列表")
    return api_success(data={
        'disk_partition': list(Node_DiskPartition.objects.filter(node=node).values_list('device', flat=True))
    })


def get_alarm_setting(req: HttpRequest, node_uuid=None):
    """获取节点告警设置"""
    if node_uuid is None:
        req_json = req.validated_data
        node_uuid = req_json['node_uuid']
    if node_uuid is None:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    from src.apps.core.authz.resource import default_resource_authz_service
    actor = get_user_by_id(get_user_id_from_request(req))
    if not default_resource_authz_service.can_node(actor, node.uuid, "node.alarm.read"):
        return api_error(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限查看该节点告警设置"), http_status=403)
    alarm_setting = (
        Node_AlarmSetting.objects
        .select_related("network_rule")
        .prefetch_related("general_rules", "disk_used_rules__device")
        .filter(node=node)
        .first()
    )
    general_rules = {rule.module: rule for rule in alarm_setting.general_rules.all()} if alarm_setting else {}
    cpu_rule = general_rules.get("CPU")
    memory_rule = general_rules.get("Memory")
    network_rule = alarm_setting.network_rule if alarm_setting else None
    disk_rules = list(alarm_setting.disk_used_rules.all()) if alarm_setting else []
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "节点信息", f"获取节点{node.name}(uuid:{node.uuid})告警设置")
    return api_success(data={
        'enable': alarm_setting.enable if alarm_setting else False,
        'delay_seconds': alarm_setting.delay_seconds if alarm_setting else None,
        'interval': alarm_setting.interval if alarm_setting else None,
        'cpu': {
            'enable': cpu_rule.enable if cpu_rule else False,
            'threshold': cpu_rule.threshold if cpu_rule else None,
            'updated_at': cpu_rule.updated_at if cpu_rule else None,
        },
        'memory': {
            'enable': memory_rule.enable if memory_rule else False,
            'threshold': memory_rule.threshold if memory_rule else None,
            'updated_at': memory_rule.updated_at if memory_rule else None,
        },
        'network': {
            'enable': network_rule.enable if network_rule else False,
            'send_threshold': network_rule.send_threshold if network_rule else None,
            'send_threshold_unit': network_rule.send_threshold_unit if network_rule else NETWORK_RATE_UNIT_DEFAULT,
            'receive_threshold': network_rule.receive_threshold if network_rule else None,
            'receive_threshold_unit': network_rule.receive_threshold_unit if network_rule else NETWORK_RATE_UNIT_DEFAULT,
            'updated_at': network_rule.updated_at if network_rule else None,
        },
        'disk': [
            {
                'device': i.device.device,
                'threshold': i.threshold
            } for i in disk_rules
        ]
    })

def save_alarm_setting(req: HttpRequest, node_uuid=None):
    """保存节点告警设置（由 ResourceAuthzService 统一裁决 node.alarm.manage，修复 R12）"""
    req_json = req.validated_data
    node_uuid: str = node_uuid or req_json.get('node_uuid')
    setting: dict | None = req_json.get('setting')
    if not (node_uuid and setting):
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    from src.apps.core.authz.resource import default_resource_authz_service
    actor = get_user_by_id(get_user_id_from_request(req))
    if not default_resource_authz_service.can_node(actor, node.uuid, "node.alarm.manage"):
        return api_error(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限修改该节点告警设置"), http_status=403)
    with transaction.atomic():
        if not Node_AlarmSetting.objects.filter(node=node).exists():
            a_setting = init_node_alarm_setting(node)
        else:
            a_setting = Node_AlarmSetting.objects.filter(node=node).first()
        for key, value in setting.items():
            match key:
                case 'enable':
                    a_setting.enable = value
                case 'delay_seconds':
                    a_setting.delay_seconds = value
                case 'interval':
                    a_setting.interval = value
                case 'cpu':
                    cpu_rule = a_setting.general_rules.filter(module="CPU").first()
                    cpu_rule.enable = value.get("enable")
                    cpu_rule.threshold = value.get("threshold")
                    cpu_rule.save()
                case 'memory':
                    memory_rule = a_setting.general_rules.filter(module="Memory").first()
                    memory_rule.enable = value.get("enable")
                    memory_rule.threshold = value.get("threshold")
                    memory_rule.save()
                case 'network':
                    network_rule = a_setting.network_rule
                    network_rule.enable = value.get("enable")
                    network_rule.send_threshold = value.get("send_threshold")
                    network_rule.send_threshold_unit = value.get("send_threshold_unit") or NETWORK_RATE_UNIT_DEFAULT
                    network_rule.receive_threshold = value.get("receive_threshold")
                    network_rule.receive_threshold_unit = value.get("receive_threshold_unit") or NETWORK_RATE_UNIT_DEFAULT
                    network_rule.save()
                case 'disk':
                    disk_rules = a_setting.disk_used_rules
                    devices = []
                    for i in value:
                        if not i.get('device'):
                            continue
                        device = Node_DiskPartition.objects.filter(node=node, device=i.get('device')).first()
                        if not device:
                            Log.warning(f"Disk {i.get('device')} does not exist")
                            continue
                        if device in devices:
                            Log.warning(f"{i.get('device')} disk has been used")
                            continue
                        devices.append(device)
                        if disk_rules.filter(device=device).exists():
                            rule = disk_rules.filter(device=device).first()
                            rule.threshold = i.get('threshold')
                            rule.save()
                        else:
                            a_setting.disk_used_rules.add(Node_AlarmSetting.DiskUsedAlarmRule.objects.create(
                                device=device,
                                threshold=i.get('threshold'),
                            ))
                    disk_rules.exclude(device__in=devices).delete()
        a_setting.save()
    def _post_save():
        default_audit_publisher.write_audit(get_user_id_from_request(req), "编辑节点告警设置", "节点信息", f"设置数据：{setting}")
        default_node_command_bus.send_channel_message_sync(
            NodeChannelMessage(
                node_uuid=str(node_uuid),
                event_type='reload_alarm_setting',
                payload={},
                payload_key='inline',
            )
        )
    transaction.on_commit(_post_save)
    return api_success(message=i18n_text(MSG_NODE_ALARM_UPDATED, fallback="保存成功"))
