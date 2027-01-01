"""节点工具函数：节点 Token 加解密与缓存、节点查询统计、告警设置装配与用户节点权限过滤。"""
import base64
import hashlib
import uuid as _uuid

from asgiref.sync import sync_to_async
from django.apps import apps
from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.db.models import Q, QuerySet
from django.utils import timezone
from src.apps.core.crypto.symmetric import CryptoSymmetricError, SymmetricCipher

from src.apps.node_manager.entity.alarm_setting import (
    AlarmSetting,
    cpu,
    disk,
    memory,
    network,
    NETWORK_RATE_UNIT_DEFAULT,
)
from src.apps.node_manager.models import Node, Node_BaseInfo, Node_DiskPartition, Node_AlarmSetting, \
    Node_Event
from src.apps.group.manager.models import Node_Group
from src.apps.group.manager.utils.groupUtil import node_group_id_exists, get_node_group_by_id
from src.apps.user_manager.models import User
from src.apps.core.authz.service import default_authorization_service as authz
from src.util.permissions import PERM_VIEW_ALL_NODE
from src.util.passwordUtils import verify_password
from src.util.excelUtils import *
from src.util.logger import Log

config = apps.get_app_config('setting').get_config
NODE_TOKEN_CACHE_TTL_SECONDS = 24 * 60 * 60


def _schedule_local_time_and_weekday(now=None):
    """将授权时间窗按系统默认时区解释，而非 UTC 时钟。"""
    current = timezone.localtime(now or timezone.now())
    return current.time(), current.weekday()


def _has_global_node_access(user: User) -> bool:
    """判断用户是否具备查看全量节点的权限（权限查询异常时视为否）。"""
    if not user:
        return False
    try:
        from src.apps.core.authz.service import default_authorization_service as authz

        return authz.check_user_permission(user, PERM_VIEW_ALL_NODE)
    except Exception:
        return False


def _node_token_cipher() -> tuple[SymmetricCipher, bytes]:
    """构造节点 Token 加密器与遗留 Fernet 密钥材料（用于旧密文兼容解密）。"""
    secret_bytes = settings.SECRET_KEY.encode("utf-8")
    key_material = hashlib.sha256(secret_bytes).digest()
    return (
        SymmetricCipher(secret_bytes, domain="node_token"),
        base64.urlsafe_b64encode(key_material),
    )


def encrypt_node_token_secret(token: str) -> str:
    """加密节点 Token 明文。"""
    cipher, _ = _node_token_cipher()
    return cipher.encrypt(token.encode("utf-8"))


def decrypt_node_token_secret(ciphertext: str) -> str:
    """解密节点 Token 密文（兼容遗留 Fernet 密文）。"""
    cipher, legacy_key = _node_token_cipher()
    return cipher.decrypt(ciphertext, legacy_fernet_key=legacy_key).decode("utf-8")


def save_node_token_secret(node: Node, token: str):
    """
    保存节点Token的可恢复密文，用于HMAC认证时校验签名。
    token_hash仍用于兼容旧明文登录校验。
    """
    if not isinstance(node, Node) or not token:
        return
    node.token_ciphertext = encrypt_node_token_secret(token)
    node.save(update_fields=['token_ciphertext'])
    node_uuid = str(node.uuid)
    transaction.on_commit(
        lambda: cache.set(
            f"node_token_{node_uuid}",
            token,
            timeout=NODE_TOKEN_CACHE_TTL_SECONDS,
        )
    )


def get_node_token_secret(node: Node) -> str | None:
    """读取节点 Token：优先 Redis 缓存，未命中时解密落库密文并回填缓存；密文损坏时记日志并返回 None。"""
    if not isinstance(node, Node):
        return None
    token = cache.get(f"node_token_{node.uuid}")
    if token:
        return token
    if not node.token_ciphertext:
        return None
    try:
        token = decrypt_node_token_secret(node.token_ciphertext)
        cache.set(f"node_token_{node.uuid}", token, timeout=NODE_TOKEN_CACHE_TTL_SECONDS)
        return token
    except CryptoSymmetricError:
        Log.error(f"节点{node.name}({node.uuid})Token密文校验失败")
        return None


def node_name_exists(node_name) -> bool:
    """检查节点名是否存在"""
    return Node.objects.filter(name=node_name).exists()


def node_uuid_exists(node_uuid) -> bool:
    """检查节点UUID是否存在，无效UUID格式直接返回False"""
    try:
        _uuid.UUID(str(node_uuid))
    except (ValueError, AttributeError, TypeError):
        return False
    return Node.objects.filter(uuid=node_uuid).exists()


def get_node_by_uuid(node_uuid) -> Node:
    """根据节点UUID获取节点实例"""
    return Node.objects.get(uuid=node_uuid)


def get_node_by_name(node_name) -> Node:
    """根据节点名获取节点实例"""
    return Node.objects.get(name=node_name)


def get_node_count() -> int:
    """获取节点数量"""
    return Node.objects.count()


def get_node_online_count() -> int:
    """获取在线节点数量"""
    return Node_BaseInfo.objects.filter(online=True).count()


def get_node_offline_count() -> int:
    """获取离线节点数量"""
    return get_node_count() - Node_BaseInfo.objects.filter(online=True).count()


def get_node_warning_count() -> int:
    """获取正在告警的节点数量"""
    count = Node.objects.filter(
        Q(node_event__level__in=["Warning", "Error"]) & Q(node_event__end_time=None)).distinct().count()
    return count


def get_user_node_count(user: User) -> int:
    """获取用户可用的节点数量"""
    return filter_user_available_nodes(user).count()


def get_user_node_online_count(user: User) -> int:
    """获取用户可用的在线节点数量"""
    return filter_user_available_nodes(user, Node.objects.filter(node_baseinfo__online=True)).count()


def get_user_node_offline_count(user: User) -> int:
    """获取用户可用的离线节点数量"""
    return get_user_node_count(user) - filter_user_available_nodes(user, Node.objects.filter(
        node_baseinfo__online=True)).count()


def get_user_node_warning_count(user: User) -> int:
    """获取用户可用的正在告警的节点数量"""
    node_uuids = filter_user_available_nodes(user).values_list('uuid')
    Node_Event.objects.filter(level__in=["Warning", "Error"]).filter(end_time=None).filter()
    return Node_Event.objects.filter(level__in=["Warning", "Error"]).filter(end_time=None).filter(
        node_id__in=[u for u in node_uuids[0]]).count()


def node_set_group(node_uuid, group_id) -> bool:
    """把节点加入指定分组并设为主分组；分组或节点不存在时记日志并返回 False。"""
    if not node_group_id_exists(group_id):
        Log.error('Node Group does not exist')
        return False
    if not node_uuid_exists(node_uuid):
        Log.error("Node UUID does not exist")
        return False
    node = Node.objects.get(uuid=node_uuid)
    from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
    group = get_node_group_by_id(group_id)
    node.group = group
    node.save(update_fields=['group'])
    node_membership_repo.add_node_to_group(node, group, primary=True)
    return True


def node_remove_group(node_uuid) -> bool:
    """把节点从主分组移除并清空旧的分组关联。"""
    if not node_uuid_exists(node_uuid):
        Log.error("节点UUID不存在")
        return False
    node = Node.objects.get(uuid=node_uuid)
    from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
    primary_group = node_membership_repo.get_primary_group(node)
    if primary_group:
        node_membership_repo.remove_node_from_group(node, primary_group)
    if node.group_id is not None:
        node.group = None
        node.save(update_fields=['group'])
    return True


def verify_node_token(node: Node, token) -> bool:
    """
    验证节点Token
    """
    if not isinstance(node, Node):
        return False

    return verify_password(node.token_hash, token, node.token_salt)


async def refresh_node_info(node: Node, data):
    """按上报数据刷新节点基础信息（内存/swap 总量变化时落库），节点不存在返回 False。"""
    memory_data = data.get('memory')
    swap_data = data.get('swap')
    try:
        node_info = await Node_BaseInfo.objects.aget(node=node)
    except apps.node_manager.models.Node_BaseInfo.DoesNotExist:
        return False
    if not node_info:
        raise RuntimeError("Node does not exist.")
    flag = False
    if node_info.memory_total != memory_data['total']:
        flag = True
        node_info.memory_total = memory_data['total']
    if node_info.swap_total != swap_data['total']:
        flag = True
        node_info.swap_total = swap_data['total']
    if flag:
        await node_info.asave()


def _mount_point_rank(partition: dict) -> tuple[int, int]:
    """同一设备多个挂载点时的代表性排序：根挂载优先，其次路径最短。"""
    mount_point = partition.get("mount_point")
    if not isinstance(mount_point, str) or not mount_point:
        return (2, 0)
    if mount_point == "/":
        return (0, 0)
    return (1, len(mount_point))


def dedupe_disk_partitions(partitions) -> list[dict]:
    """按设备去重分区列表，每个设备只保留一条最具代表性的记录。

    同一块设备可以出现多次（bind mount、同一文件系统挂载到多个路径），
    这不是错误数据；缺少合法 device 的条目会被跳过。
    """
    best: dict[str, dict] = {}
    limits = {key: Node_DiskPartition._meta.get_field(key).max_length
              for key in ("device", "mount_point", "fs_type")}
    for partition in partitions:
        if not isinstance(partition, dict):
            continue
        device = partition.get("device")
        if not isinstance(device, str) or not device or len(device) > limits["device"] or "\x00" in device:
            continue
        partition = dict(partition)
        for key in ("mount_point", "fs_type"):
            value = partition.get(key)
            if not isinstance(value, str) or len(value) > limits[key] or "\x00" in value:
                partition[key] = None
        current = best.get(device)
        if current is None or _mount_point_rank(partition) < _mount_point_rank(current):
            best[device] = partition
    return list(best.values())


def _normalize_disk_partitions(disk_partition: list) -> list[dict]:
    """校验并归一化分区列表；每个设备只保留一条记录。"""
    if not isinstance(disk_partition, list):
        raise TypeError("disk_partition 必须是列表")
    validated: list[dict] = []
    for index, data in enumerate(disk_partition):
        if not isinstance(data, dict):
            raise TypeError(f"disk_partition[{index}] 必须是对象")
        for field in ("device", "mount_point", "total", "used"):
            if field not in data:
                raise KeyError(field)
        device = data["device"]
        if not isinstance(device, str) or not device:
            raise ValueError(f"disk_partition[{index}].device 非法")
        validated.append({
            "device": device,
            "mount_point": data["mount_point"],
            "fs_type": data.get("fs_type"),
            "total": data["total"],
            "used": data["used"],
        })
    return dedupe_disk_partitions(validated)


def _update_disk_partition_sync(node_pk, disk_partition: list) -> None:
    """在事务内替换节点分区，预校验完成前不修改数据库。

    分区行按内容 diff：容量与挂载点未变化的行跳过 UPDATE，避免遥测路径
    每轮上报对上百个分区做无差别重写（SQLite 开发环境的主要写放大源）。
    """
    normalized = _normalize_disk_partitions(disk_partition)
    with transaction.atomic():
        node = Node.objects.select_for_update().get(pk=node_pk)
        node_info = Node_BaseInfo.objects.select_for_update().get(node=node)
        existing = {
            disk.device: disk
            for disk in Node_DiskPartition.objects.select_for_update().filter(node=node)
        }
        devices = [item["device"] for item in normalized]
        Node_DiskPartition.objects.filter(node=node).exclude(device__in=devices).delete()
        persisted_disks = []
        for data in normalized:
            disk = existing.get(data["device"])
            if disk is None:
                disk = Node_DiskPartition(node=node, device=data["device"])
                disk.mount_point = data["mount_point"]
                disk.fs_type = data["fs_type"]
                disk.total = data["total"]
                disk.used = data["used"]
                disk.save()
            elif (
                disk.mount_point != data["mount_point"]
                or disk.fs_type != data["fs_type"]
                or disk.total != data["total"]
                or disk.used != data["used"]
            ):
                disk.mount_point = data["mount_point"]
                disk.fs_type = data["fs_type"]
                disk.total = data["total"]
                disk.used = data["used"]
                disk.save()
            persisted_disks.append(disk)
        node_info.disk_list.set(persisted_disks)


async def update_disk_partition(node: Node, disk_partition: list):
    """异步适配器：事务性同步节点分区。"""
    await sync_to_async(_update_disk_partition_sync)(node.pk, disk_partition)


def init_node_alarm_setting(node: Node):
    """按系统默认配置初始化节点告警设置（含网络、CPU、内存规则）。"""
    node_default_alarm_setting = config().node_default_alarm_setting
    """初始化节点告警设置"""
    a_setting = Node_AlarmSetting.objects.create(
        node=node,
        enable=node_default_alarm_setting.enable,
        delay_seconds=node_default_alarm_setting.delay_seconds,
        interval=node_default_alarm_setting.interval,
        network_rule=Node_AlarmSetting.NetworkAlarmRule.objects.create(
            module="Network",
            enable=node_default_alarm_setting.network__enable,
            send_threshold=node_default_alarm_setting.network__send_threshold,
            send_threshold_unit=NETWORK_RATE_UNIT_DEFAULT,
            receive_threshold=node_default_alarm_setting.network__receive_threshold,
            receive_threshold_unit=NETWORK_RATE_UNIT_DEFAULT,
        )
    )
    a_setting.general_rules.add(
        Node_AlarmSetting.GeneralAlarmRule.objects.create(
            module="CPU",
            enable=node_default_alarm_setting.cpu__enable,
            threshold=node_default_alarm_setting.cpu__threshold
        )
    )
    a_setting.general_rules.add(
        Node_AlarmSetting.GeneralAlarmRule.objects.create(
            module="Memory",
            enable=node_default_alarm_setting.memory__enable,
            threshold=node_default_alarm_setting.memory__threshold
        )
    )
    return a_setting


def load_node_alarm_setting(node: Node):
    """从落库配置装配节点告警设置实体（无配置时返回默认值）。"""
    alarm_setting = Node_AlarmSetting.objects.filter(node=node).first()
    cpu_rule = alarm_setting.general_rules.filter(module="CPU").first() if alarm_setting else None
    memory_rule = alarm_setting.general_rules.filter(module="Memory").first() if alarm_setting else None
    network_rule = alarm_setting.network_rule if alarm_setting else None
    disk_rules = alarm_setting.disk_used_rules.all() if alarm_setting and alarm_setting.disk_used_rules.exists() else []
    setting: AlarmSetting = AlarmSetting(
        enable=alarm_setting.enable if alarm_setting else False,
        delay_seconds=alarm_setting.delay_seconds if alarm_setting else 360,
        interval=alarm_setting.interval if alarm_setting else 60,
        cpu=cpu(
            enable=cpu_rule.enable if cpu_rule else False,
            threshold=cpu_rule.threshold if cpu_rule else None
        ),
        memory=memory(
            enable=memory_rule.enable if memory_rule else False,
            threshold=memory_rule.threshold if memory_rule else None
        ),
        network=network(
            enable=network_rule.enable if network_rule else False,
            send_threshold=network_rule.send_threshold if network_rule else None,
            send_threshold_unit=network_rule.send_threshold_unit if network_rule else NETWORK_RATE_UNIT_DEFAULT,
            receive_threshold=network_rule.receive_threshold if network_rule else None,
            receive_threshold_unit=network_rule.receive_threshold_unit if network_rule else NETWORK_RATE_UNIT_DEFAULT,
        ),
        disk=[disk(
            device=i.device.device,
            threshold=i.threshold
        ) for i in disk_rules]
    )
    return setting


def filter_user_available_nodes(user: User, base: Node = None, *, permission_code: str = "node.view"):
    """过滤用户可用的节点（统一委托给 ResourceAuthzService，SQL 索引下推分页）。"""
    from src.apps.core.authz.resource import default_resource_authz_service

    return default_resource_authz_service.filter_nodes(user, permission_code, base_qs=base)


def is_node_available_for_user(user, node, *, permission_code: str = "node.view"):
    """检查用户当前是否具备对指定节点的权限（统一委托给 ResourceAuthzService）。"""
    if not user or not node:
        return False
    from src.apps.core.authz.resource import default_resource_authz_service

    return default_resource_authz_service.can_node(user, node.uuid, permission_code)


def get_import_node_list_excel_object():
    """
    获取导入节点列表ExcelUtils对象
    """
    cols = [
        ExcelColumn("节点名", 'str', validate=ColumnValidate(max=30)),
        ExcelColumn("节点标签列表（英文逗号分隔）", 'str', validate=ColumnValidate(null=False, max=256)),
        ExcelColumn("节点备注", 'str', validate=ColumnValidate(null=False, max=256)),
        ExcelColumn("集群", 'select',
                    validate=ColumnValidate(null=False, select=[group.name for group in Node_Group.objects.all()])),
        ExcelColumn("启用节点登录限制", 'bool', validate=ColumnValidate(null=False)),
        ExcelColumn("节点登录限制方法", 'select', validate=ColumnValidate(null=False, select=["限制IP", "限制网段"])),
        ExcelColumn("节点登录限制值", 'str', validate=ColumnValidate(null=False)),
    ]
    return ExcelUtils({"节点列表": ExcelTable(cols)})


async def a_load_node_alarm_setting(node: Node) -> AlarmSetting:
    """异步版 load_node_alarm_setting：读取落库告警规则并装配设置实体（无配置时返回默认值）。"""
    Log.debug("load node alarm setting")
    alarm_setting = await Node_AlarmSetting.objects.filter(node=node).afirst()
    cpu_rule = await alarm_setting.general_rules.filter(module="CPU").afirst() if alarm_setting else None
    memory_rule = await alarm_setting.general_rules.filter(module="Memory").afirst() if alarm_setting else None
    network_rule = await sync_to_async(lambda: alarm_setting.network_rule)() if alarm_setting else None
    setting: AlarmSetting = AlarmSetting(
        enable=alarm_setting.enable if alarm_setting else False,
        delay_seconds=alarm_setting.delay_seconds if alarm_setting else 360,
        interval=alarm_setting.interval if alarm_setting else 60,
        cpu=cpu(
            enable=cpu_rule.enable if cpu_rule else False,
            threshold=cpu_rule.threshold if cpu_rule else None
        ),
        memory=memory(
            enable=memory_rule.enable if memory_rule else False,
            threshold=memory_rule.threshold if memory_rule else None
        ),
        network=network(
            enable=network_rule.enable if network_rule else False,
            send_threshold=network_rule.send_threshold if network_rule else None,
            send_threshold_unit=network_rule.send_threshold_unit if network_rule else NETWORK_RATE_UNIT_DEFAULT,
            receive_threshold=network_rule.receive_threshold if network_rule else None,
            receive_threshold_unit=network_rule.receive_threshold_unit if network_rule else NETWORK_RATE_UNIT_DEFAULT,
        ),
        disk=[disk(
            device=await sync_to_async(lambda: i.device.device)(),
            threshold=i.threshold
        ) async for i in alarm_setting.disk_used_rules.all()]
    )
    return setting


def filter_node(
        result: QuerySet[Node], status: list[str] = None, auth_restriction: bool | None = None,
        warning: bool | None = None):
    """按在线状态、告警与登录限制过滤节点查询集。"""
    q = Q()

    if status is not None:
        status_q = Q()
        for s in status:
            if s == "online":
                status_q |= Q(node_baseinfo__online=True)
            elif s == "offline":
                status_q |= Q(node_baseinfo__online=False)
            elif s == "uninitialized":
                status_q |= Q(node_baseinfo__online=None)
        q &= status_q

    if warning is not None:
        if warning:
            q &= Q(node_event__level__in=["Warning", "Error"], node_event__end_time=None)
        else:
            q &= ~Q(node_event__level__in=["Warning", "Error"], node_event__end_time=None)

    if auth_restriction is not None:
        q &= Q(auth_restrictions_enable=auth_restriction)

    return result.filter(q).distinct()


def _reported_cpu_model(value: str, architecture: str) -> str:
    """历史客户端曾把 platform.processor() 的架构结果当作型号；未知应为空。"""
    model = str(value or "").strip()
    architectures = {"x86_64", "x86-64", "amd64", "x64", "i386", "i686", "aarch64", "arm64",
                     "arm", "armv7l", "loong64", "loongarch64", "riscv64", "ppc64le", "s390x"}
    return "" if model.casefold() in architectures | {str(architecture or "").casefold()} else model


def parse_non_negative_uint64(value, default=0):
    if isinstance(value, str) and len(value) <= 19 and value.isascii() and value.isdecimal():
        value = int(value)
    return value if type(value) is int and 0 <= value < 2**63 else default


_VIRTUAL_FS_TYPES = frozenset("tmpfs devtmpfs overlay squashfs proc sysfs cgroup cgroup2 ramfs autofs mqueue tracefs debugfs securityfs pstore hugetlbfs fuse.lxcfs nsfs efivarfs nfs nfs4 cifs".split())


def aggregate_disk_storage_bytes(disks):
    total = free = 0
    seen = set()
    for disk in disks or ():
        if not isinstance(disk, dict):
            if not isinstance(disk, Node_DiskPartition):
                continue
            disk = dict(device=disk.device, fs_type=disk.fs_type, total=disk.total, used=disk.used)
        device = str(disk.get("device") or "")
        if not device or device in seen or device.startswith("/dev/loop") or str(disk.get("fs_type")).lower() in _VIRTUAL_FS_TYPES:
            continue
        size = parse_non_negative_uint64(disk.get("total"))
        used = parse_non_negative_uint64(disk.get("used", 0), size)
        seen.add(device)
        total += size
        free += min(size, parse_non_negative_uint64(disk.get("free"), max(0, size - used)))
    return (total, free) if total < 2**63 else (0, 0)


def update_hardware(base, model, total, free, disks):
    if isinstance(model, str):
        base.cpu_model = _reported_cpu_model(model, base.architecture)[:160] or base.cpu_model
    total = parse_non_negative_uint64(total)
    free = parse_non_negative_uint64(free)
    if not total and disks:
        total, free = aggregate_disk_storage_bytes(disks)
    base.storage_total_bytes = total
    base.storage_free_bytes = min(total, free)
