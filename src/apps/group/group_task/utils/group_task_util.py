import re
import uuid
from datetime import datetime
from uuid import UUID

from django.db.models import QuerySet
from django.utils import timezone

from src.apps.group.group_task.models import GroupTask_Cycle, GroupTask
from src.apps.group.manager.models import Node_Group
from src.apps.group.manager.services.group_resolver import group_resolver
from src.apps.node_manager.rpc import default_command_rpc
from src.apps.node_manager.utils.node_cache import sync_node_init_config_cache
from src.util.logger import Log

day_mapping = {
    1: 'monday',
    2: 'tuesday',
    3: 'wednesday',
    4: 'thursday',
    5: 'friday',
    6: 'saturday',
    7: 'sunday',
}


def createCycle(cycle: dict, g_task):
    """
    创建周期对象
    """
    if not cycle:
        return GroupTask_Cycle()

    cycle_obj = GroupTask_Cycle()
    cycle_obj.time = cycle.get('time', '00:00') if cycle.get('time') != '' else '00:00'
    cycle_obj.group_task = g_task
    weeks = {
        int(value)
        for value in cycle.get('week', [])
        if str(value).strip().isdigit()
    }
    cycle_obj.monday = 1 in weeks
    cycle_obj.tuesday = 2 in weeks
    cycle_obj.wednesday = 3 in weeks
    cycle_obj.thursday = 4 in weeks
    cycle_obj.friday = 5 in weeks
    cycle_obj.saturday = 6 in weeks
    cycle_obj.sunday = 7 in weeks
    return cycle_obj


def str_time_to_second(str_time: str) -> int:
    """将 HH:MM 格式时间字符串转换为秒数。"""
    time_obj = datetime.strptime(str_time, "%H:%M")

    time_only = time_obj.time()

    total_seconds = time_only.hour * 3600 + time_only.minute * 60
    return total_seconds


async def getCycle(uuids) -> dict:
    """
    根据 集群任务ID获取 任务周期对象
    """
    cycle_obj: GroupTask_Cycle = await GroupTask_Cycle.objects.filter(
        group_task__uuid=uuids
    ).order_by("-id").afirst()
    if not cycle_obj:
        return {}
    week = []
    if cycle_obj.monday:
        week.append(1)
    if cycle_obj.tuesday:
        week.append(2)
    if cycle_obj.wednesday:
        week.append(3)
    if cycle_obj.thursday:
        week.append(4)
    if cycle_obj.friday:
        week.append(5)
    if cycle_obj.saturday:
        week.append(6)
    if cycle_obj.sunday:
        week.append(7)
    return {
        'time': cycle_obj.time.strftime('%H:%M'),
        'week': week
    }


async def by_type_get_exec_time(task: GroupTask):
    """
    根据 任务类型 获取执行时间
    """

    if task.exec_type == 'cycle':
        cycle = await getCycle(task.uuid)
        str_exec_time = cycle.get('time')
        return str_time_to_second(str_exec_time)
    if task.exec_type == 'interval':
        return task.interval
    if task.exec_type == 'date-time':
        return task.that_time.timestamp()
    return None


async def get_the_task_of_node(task: GroupTask = None):
    """
    封装 节点 需要的 集群任务数据
    """
    exec_time = await by_type_get_exec_time(task)
    weeks = []
    if task.exec_type == 'cycle':
        weeks = (await getCycle(task.uuid)).get('week', [])
    return {
        'name': task.name,
        'uuid': str(task.uuid),
        'type': task.exec_type,
        'exec_path': task.exec_path,
        'time': exec_time,
        'exec_count': task.exec_count,
        'shell': task.command,
        'week': weeks,
    }


def handle_change_task(t, task_uuid: UUID = None, group=None, task: GroupTask = None, user=None):
    """
    任务变更时向所有节点发送变更事件。

    创建、更新、启用计划属于高权限动作，必须经 Guard 确认（负责人离线
    确认或团队审批）后才推送；禁用、删除只降权，直接下发 ``remove``。
    add -> 需要 任务实例
    remove -> 需要 任务uuid 所在组
    reload -> 需要 任务实例（先移除旧计划，再对批准后的新计划走 Guard）
    """
    data: dict[str, str | dict]
    if t == 'remove':
        data = {
            'action': t,
            'data': str(task_uuid)
        }
        group_task_change(group, data, user=user)
        return
    if task is None:
        return
    if not task.enable or task_should_not_push(task):
        if t == 'reload':
            # 更新请求可能把已启用任务改为禁用；必须移除节点上的旧计划，
            # 否则节点会继续执行旧配置。
            group_task_change(
                task.node_group,
                {'action': 'remove', 'data': str(task.uuid)},
                user=user,
            )
        return
    from src.apps.group.group_task.services import schedule_guard

    outcome = schedule_guard.submit_schedule_change(
        task,
        requested_by_user_id=user.id if user is not None else None,
    )
    if outcome.get('status') == 'blocked':
        Log.warning(f"集群任务 {task.uuid} 计划未下发: {outcome.get('reason')}")


def group_task_change(group: Node_Group, data, user=None):
    """向节点组内所有节点下发集群任务变更指令。"""
    selection = group_resolver.resolve(group, user=user or group.leader)
    action = str((data or {}).get("action") or "").strip().lower() if isinstance(data, dict) else ""
    raw_data = (data or {}).get("data") if isinstance(data, dict) else None
    task_dict = raw_data if isinstance(raw_data, dict) else None
    task_uuid = str(raw_data or (task_dict.get("uuid") if task_dict else "") or "")
    actor_id = getattr(user, "id", None) if user is not None else getattr(group, "leader_id", None)
    for node in selection.nodes:
        node_uuid = str(node.uuid)
        try:
            default_command_rpc.manage_scheduled_task(
                node_uuid,
                action=action or "reload",
                task=task_dict,
                task_uuid=task_uuid,
                actor_user_id=actor_id,
            )
        except Exception as exc:
            Log.warning(f"[GroupTask] 节点 {node_uuid} 定时任务下发跳过 ({action}): {exc}")
        try:
            sync_node_init_config_cache(node_uuid, mark_stale=True)
        except Exception as exc:
            Log.warning(f"[GroupTask] 刷新节点 init_config 缓存失败 node={node_uuid}: {exc}")


def task_should_not_push(task: GroupTask) -> bool:
    """
    判断任务是否不需要推送
    """
    if not task.enable:
        return True
    if task.exec_type == 'date-time':
        return task.that_time < timezone.now()
    if task.exec_count is not None:
        return int(task.exec_count) <= 0

    return False


def by_key_get_uuid(key: str) -> UUID:
    """
    根据 特定 key 获取 uuid 非随机
    使用 uuid5 基于命名空间生成确定性 UUID，替代不安全的 MD5 直接转换。
    """
    NAMESPACE = UUID('6ba7b810-9dad-11d1-80b4-00c04fd430c8')  # uuid.NAMESPACE_DNS
    return uuid.uuid5(NAMESPACE, key)


def write_file(file_path, content):
    """追加写入文件内容。"""
    with open(file_path, 'a+', encoding='utf-8') as file:
        file.write(content)


def command_legal(command: str, command_list: list[str]):
    """检查命令是否命中给定规则列表。

    列表中的每一项既按正则匹配，也按子串匹配。配置项由管理员在系统设置中
    逐行维护，可能出现语法错误的正则，此时该条规则降级为仅做子串匹配，
    避免一次配置失误让所有命令校验请求返回 500。

    Args:
        command: 待校验的命令文本。
        command_list: 规则列表，每项为一条正则兼子串模式。

    Returns:
        bool: 未命中任何规则返回 True，命中返回 False。
    """
    for c in command_list:
        if not c:
            continue
        try:
            if re.match(c, command):
                return False
        except re.error:
            # 非法正则：跳过正则匹配，继续走下面的子串匹配。
            continue
    for c in command_list:
        if not c:
            continue
        if c in command:
            return False
    return True


def is_uuid(uuid_str: str):
    """判断字符串是否为合法 UUID 格式。"""
    try:
        uuid.UUID(uuid_str)
        return True
    except ValueError:
        return False


def filter_page_result(
        r_l: QuerySet[GroupTask],
        enable: bool | None = None,
        exec_type: str | None = None,
        node_group: int = None
):
    """
    过滤结果
    """
    if enable is not None:
        r_l = r_l.filter(enable=enable)
    if exec_type:
        r_l = r_l.filter(exec_type=exec_type)
    if node_group:
        r_l = r_l.filter(node_group__id=node_group)
    return r_l
