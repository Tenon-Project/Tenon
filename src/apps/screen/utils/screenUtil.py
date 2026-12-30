import time

from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.screen.entity.ScreenCacheKey import ScreenCacheKey
from src.apps.screen.utils.CacheUtil import CacheUtil
from src.apps.user_manager.models import User
from django.utils import timezone
from src.apps.node_manager.utils.node_cache import get_node_usage_many
from src.util.logger import Log

cache = CacheUtil()
keys = ScreenCacheKey()


def _current_time():
    """获取当前时间，带时区信息时转换为本地时间。

    Returns:
        当前的 ``datetime`` 对象。
    """
    now = timezone.now()
    return timezone.localtime(now) if timezone.is_aware(now) else now


def node_go_online(node_info: dict):
    """记录一个节点上线并写入在线缓存。

    Args:
        node_info: 包含 ``uuid`` 等字段的节点信息字典。
    """
    node_online_info: dict = cache.get(keys.on_line_count) or {}
    if node_online_info.get(node_info.get('uuid')) is not None:
        return
    node_online_info[node_info.get('uuid')] = node_info
    cache.set(keys.on_line_count, node_online_info)


def node_go_offline(node_uuid):
    """记录一个节点下线并从在线缓存移除。

    Args:
        node_uuid: 节点 UUID。
    """
    node_online_info: dict = cache.get(keys.on_line_count) or {}
    node_online_info.pop(str(node_uuid), None)
    node_online_info.pop(node_uuid, None)
    cache.set(keys.on_line_count, node_online_info)


def node_in_task():
    """一个节点进入任务"""
    try:
        cache.incr(keys.tasking_count)
    except ValueError:
        cache.set(keys.tasking_count, 1)


def node_out_task():
    """一个节点退出任务"""
    try:
        cache.decr(keys.tasking_count)
    except ValueError:
        cache.set(keys.tasking_count, 0)


def new_node():
    """新增一个节点"""
    cache.delete(keys.node_count)


def remove_node():
    """移除一个节点"""
    cache.delete(keys.node_count)


def new_alarming(node_uuid: str, alarming_status: dict):
    """根据节点最新告警状态更新告警缓存列表。

    Args:
        node_uuid: 节点 UUID 字符串。
        alarming_status: 节点各维度告警状态字典。
    """
    node_is_alarming = _is_alarm_of(alarming_status)
    alarming_list: list[str] = cache.get(keys.alarm_count) or []

    if node_uuid not in alarming_list:
        if node_is_alarming:
            alarming_list.append(node_uuid)
            cache.set(keys.alarm_count, alarming_list)
    else:
        if not node_is_alarming:
            alarming_list.pop(alarming_list.index(node_uuid))
            cache.set(keys.alarm_count, alarming_list)


def remove_alarming(node_uuid: str):
    """从告警缓存列表中移除指定节点。

    Args:
        node_uuid: 节点 UUID 字符串。
    """
    alarming_list: list[str] = cache.get(keys.alarm_count)
    if not alarming_list:
        return
    node_uuid = str(node_uuid)
    if node_uuid in alarming_list:
        alarming_list.pop(alarming_list.index(node_uuid))
        cache.set(keys.alarm_count, alarming_list)


def task_runtime(node_uuid: str, timestamp):
    """记录节点正在运行任务及其时间戳。

    Args:
        node_uuid: 节点 UUID 字符串。
        timestamp: 任务最近活跃时间戳（秒）。
    """
    runtime_list: dict = cache.get(keys.tasking_count) or {}
    runtime_list[node_uuid] = timestamp
    cache.set(keys.tasking_count, runtime_list)


def task_stop(node_uuid: str):
    """记录节点停止运行任务并从任务缓存移除。

    Args:
        node_uuid: 节点 UUID 字符串。
    """
    runtime_list: dict = cache.get(keys.tasking_count)
    if not runtime_list:
        return
    if node_uuid in runtime_list:
        runtime_list.pop(node_uuid)
        cache.set(keys.tasking_count, runtime_list)


def new_user():
    """新增一位用户"""
    try:
        cache.incr(keys.user_count)
    except ValueError:
        cache.set(keys.user_count, 1)


def remove_user():
    """用户离开"""
    try:
        cache.decr(keys.user_count)
    except ValueError:
        cache.set(keys.user_count, 0)


def reset_cache():
    """重置缓存"""
    node_count = Node.objects.all().count()
    user_count = User.objects.all().count()

    cache.set(keys.user_count, user_count)
    cache.set(keys.node_count, node_count)
    cache.set(keys.on_line_count, {})
    cache.set(keys.alarm_count, [])
    cache.set(keys.tasking_count, {})


def _is_alarm_of(alarming_status: dict) -> bool:
    """判断节点状态中是否存在任意告警项。

    Args:
        alarming_status: 节点 CPU、内存、磁盘、网络告警状态字典。

    Returns:
        任一维度处于告警态返回 True，否则返回 False。
    """
    key = 'alerted'

    def _alerted(status: dict | None) -> bool:
        """判断单个状态字典是否标记为告警。

        Args:
            status: 待检查的状态字典。

        Returns:
            包含真值 ``alerted`` 标志返回 True，否则返回 False。
        """
        return isinstance(status, dict) and bool(status.get(key))

    def __network_is_alarm_of(network: dict | None) -> bool:
        """判断网络发送或接收是否处于告警状态。

        Args:
            network: 网络告警状态字典。

        Returns:
            发送或接收任一告警返回 True，否则返回 False。
        """
        if not isinstance(network, dict):
            return False
        return _alerted(network.get('send')) or _alerted(network.get('recv'))

    def __disk_is_alarm_of(disk_status: dict | None) -> bool:
        """判断任意磁盘设备是否处于告警状态。

        Args:
            disk_status: 各磁盘设备的告警状态映射。

        Returns:
            任一磁盘设备告警返回 True，否则返回 False。
        """
        if not isinstance(disk_status, dict):
            return False
        for status in disk_status.values():
            if _alerted(status):
                return True
        return False

    if not isinstance(alarming_status, dict):
        return False

    if _alerted(alarming_status.get(keys.alarm_key.cpu)) or \
            __disk_is_alarm_of(alarming_status.get(keys.alarm_key.disk)) or \
            _alerted(alarming_status.get(keys.alarm_key.memory)) or \
            __network_is_alarm_of(alarming_status.get(keys.alarm_key.network)):
        return True
    return False


def _remove_timeout_task(tasking: dict) -> dict:
    """移除超过 60 秒未更新的超时任务记录。

    Args:
        tasking: 节点 UUID 到最近任务时间戳的映射。

    Returns:
        移除超时条目后的原字典对象。
    """
    current_time = time.time()
    keys_to_remove = []
    for k in list(tasking.keys()):
        timestamp = tasking[k]
        time_diff = current_time - timestamp
        if time_diff > 60:
            keys_to_remove.append(k)
    for key in keys_to_remove:
        del tasking[key]
    return tasking


def pack_node_data(allowed_node_uuids: set[str] | None = None):
    """聚合在线节点的资源排行、主机状态和告警趋势数据。

    Args:
        allowed_node_uuids: 可见节点 UUID 白名单；``None`` 表示不限制。

    Returns:
        包含主机状态与各维度排行数据的主体面板字典。
    """
    raw_online_info: dict = cache.get(keys.on_line_count) or {}
    if allowed_node_uuids is not None:
        node_online_info = {
            k: v for k, v in raw_online_info.items() if str(k) in allowed_node_uuids
        }
    else:
        node_online_info = raw_online_info
    base_status: dict = {}

    # 一次性取出所有在线节点的基础信息，避免逐个节点再查一次
    online_uuids = list(node_online_info.keys())
    base_info_map = {}
    if online_uuids:
        base_infos = Node_BaseInfo.objects.filter(node__uuid__in=online_uuids).select_related('node')
        for bi in base_infos:
            base_info_map[str(bi.node.uuid)] = bi

    average_load: list = []
    network: list = []
    memory: list = []
    cpu: list = []
    disk: list = []
    alarm_trend: dict = {}
    snapshots = get_node_usage_many(node_online_info)
    for node_uuid in node_online_info:
        node_name = node_online_info.get(node_uuid).get('name')
        node_use: dict = snapshots.get(str(node_uuid))
        if node_use is None:
            continue
        node_info: dict = node_online_info.get(node_uuid)
        base_info: Node_BaseInfo = node_info.get('baseInfo')
        processor_count = base_info.processor_count if base_info else None
        if processor_count is None:
            try:
                base_info = base_info_map.get(str(node_uuid))
                if base_info and base_info.processor_count:
                    processor_count = base_info.processor_count
                    node_info['baseInfo'] = base_info
                    node_go_online(node_info)
            except Exception as e:
                Log.warning(f"大屏节点 {node_uuid} 核数信息获取失败，已跳过: {e}")
            if processor_count is None:
                continue
        one_minute = node_use.get('loadavg').get('one_minute')
        load = (one_minute / processor_count) * 100
        average_load.append({
            'name': node_name,
            'data': load
        })

        network.append({
            'name': node_name,
            'data': {
                'ip': node_info.get('ip'),
                'send': node_use.get('network_io').get('_all').get('bytes_sent'),
                'recv': node_use.get('network_io').get('_all').get('bytes_recv')
            }
        })

        memory.append({
            'name': node_name,
            'data': node_use.get('memory_used')
        })

        cpu_list: dict = node_use.get('cpu_core')
        cpu_usage_rate_list: list = []
        for c in cpu_list:
            cpu_usage_rate_list.append(cpu_list.get(c))
        cpu.append({
            'name': node_name,
            'data': max(cpu_usage_rate_list)
        })

        disk_list: list = node_use.get('disk_space')
        disk_total: float = 0
        disk_used: float = 0
        for d in disk_list:
            disk_total += d.get('total')
            disk_used += d.get('used')

        disk.append({
            'name': node_name,
            'data': {
                'total': disk_total,
                'used': disk_used / disk_total,
                'free': (disk_total - disk_used) / disk_total,
            }
        })

    raw_alarms = cache.get(keys.alarm_count) or []
    if allowed_node_uuids is not None:
        filtered_alarms = [a for a in raw_alarms if str(a) in allowed_node_uuids]
    else:
        filtered_alarms = raw_alarms
    alarm_trend['time'] = _current_time().isoformat()
    alarm_trend['data'] = len(filtered_alarms)

    base_status['host_status'] = _handle_host_status(
        node_online_info,
        allowed_node_uuids=allowed_node_uuids,
        alarm_count=len(filtered_alarms),
    )
    base_status['average_load'] = _handle_top(average_load)
    base_status['network'] = _handle_top(network, top=3, lm=lambda x: x['data']['send'] + x['data']['recv'])
    base_status['memory'] = _handle_top(memory)
    base_status['cpu'] = _handle_top(cpu)
    base_status['disk'] = _handle_top(disk, top=5, lm=lambda x: x['data']['used'] - x['data']['free'])
    base_status['alarm_trend'] = alarm_trend
    return base_status


def _handle_host_status(
    node_online_info: dict,
    *,
    allowed_node_uuids: set[str] | None = None,
    alarm_count: int | None = None,
) -> list:
    """汇总主机状态分布。

    Args:
        node_online_info: 过滤后的在线节点映射。
        allowed_node_uuids: 可见节点 UUID 白名单；``None`` 表示使用全局节点数。
        alarm_count: 已过滤的告警节点数；``None`` 表示读取全局告警缓存长度。

    Returns:
        ``[正常节点数, 告警节点数, 离线节点数]`` 列表。
    """
    node_count: int = (
        len(allowed_node_uuids)
        if allowed_node_uuids is not None
        else (cache.get(keys.node_count) or 0)
    )
    online: int = len(node_online_info.keys())
    in_alarm: int = (
        alarm_count
        if alarm_count is not None
        else len(cache.get(keys.alarm_count) or [])
    )
    # 正常 告警 离线
    return [max(0, online - in_alarm), in_alarm, max(0, node_count - online)]


def _handle_top(data: list, top: int = 10, lm=lambda x: x['data'], reverse: bool = True) -> list:
    """对排行数据按指定键函数排序并截取前 N 项。

    Args:
        data: 待排序的数据列表。
        top: 保留的条目数量，默认为 10。
        lm: 排序键提取函数，默认取 ``x['data']``。
        reverse: 是否降序排列，默认为 True。

    Returns:
        排序并截断后的列表。
    """
    new_list = sorted(data, key=lm, reverse=reverse)
    return new_list[0:top]


def get_top_data(allowed_node_uuids: set[str] | None = None):
    """汇总大屏顶部基础统计计数。

    Args:
        allowed_node_uuids: 可见节点 UUID 白名单；``None`` 表示使用全局缓存统计。

    Returns:
        包含总数、在线、离线、告警、任务中及用户数的统计字典。
    """
    tasking: dict = cache.get(keys.tasking_count) or {}
    tasking: dict = _remove_timeout_task(tasking)
    raw_online: dict = cache.get(keys.on_line_count) or {}
    raw_alarms: list = cache.get(keys.alarm_count) or []
    if allowed_node_uuids is not None:
        tasking_count = sum(1 for k in tasking.keys() if str(k) in allowed_node_uuids)
        node_online_count = sum(1 for k in raw_online.keys() if str(k) in allowed_node_uuids)
        node_count = len(allowed_node_uuids)
        alarm_count = sum(1 for a in raw_alarms if str(a) in allowed_node_uuids)
    else:
        tasking_count = len(tasking.keys())
        node_online_count = len(raw_online)
        node_count = cache.get(keys.node_count) or 0
        alarm_count = len(raw_alarms)
    return {
        'total_count': node_count,
        'on_line_count': node_online_count,
        'off_line_count': max(0, node_count - node_online_count),
        'warning_count': alarm_count,
        'task_count': tasking_count,
        'account_count': cache.get(keys.user_count) or 0
    }
