"""节点事件工具：事件与事件阶段的创建、过滤、停止及生命周期管理。"""
from asgiref.sync import sync_to_async
from django.db.models import Case, F, QuerySet, Q, Value, When
from django.utils import timezone

from src.apps.node_manager.models import Node, Node_Event
from src.util.logger import Log
from src.util.datetime_utils import parse_datetime_as_aware


class NodeEventUtil:
    """单事件生命周期管理句柄：析构或显式 stopEvent 时自动关闭事件。"""

    __stop: bool = False
    __event: Node_Event = None

    def __init__(self, node: Node, type: str, desc: str, level: str = 'Info', end_directly=False):
        """新建节点事件。

        Args:
            node: 节点对象。
            type: 事件类型。
            desc: 事件描述。
            level: 事件等级。
            end_directly: 是否直接结束事件。
        """
        self.__event = Node_Event.objects.create(
            node=node,
            type=type,
            description=desc,
            level=level,
        )
        if end_directly:
            self.__event.end_time = timezone.now()
            self.__stop = True
        Log.debug("Created NodeEvent")

    def __del__(self):
        """析构时关闭事件并置停止标记。"""
        self.__event.end_time = timezone.now()
        self.__event.save()
        self.__stop = True
        Log.debug("Deleting NodeEvent")

    def createPhase(self, title: str, data: str = ""):
        """创建事件阶段（要在关闭前）。

        Args:
            title: 事件阶段标题。
            data: 事件阶段数据。

        Raises:
            RuntimeError: 事件已处于停止状态。
        """
        if self.isStopped():
            raise RuntimeError("Event Status is Stop")
        phase = Node_Event.EventPhase.objects.create(
            node=self.__event,
            title=title,
            description=data,
        )
        self.__event.phase.add(phase)
        self.__event.save()
        Log.debug("Created Phase")

    def stopEvent(self):
        """结束该事件。

        Raises:
            RuntimeError: 事件已处于停止状态。
        """
        if self.isStopped():
            raise RuntimeError("Event Status is Stop")
        self.__event.end_time = timezone.now()
        self.__event.save()
        Log.debug(f"Event {self.__event.id} stopped")
        self.__stop = True

    def isStopped(self):
        """该事件是否已结束。

        Returns:
            已结束返回 True，否则返回 False。
        """
        return self.__stop


def getNodeEvents(node: Node):
    """获取节点事件列表"""
    return Node_Event.objects.filter(node=node)


def filterEventList(result: QuerySet[Node_Event], search: str = None, date_range: dict = None, level: list = None,
                    status: bool = None):
    """过滤事件列表。

    Args:
        result: 事件查询集。
        search: 按类型/描述模糊匹配的关键词。
        date_range: 起止时间字典（键 ``start`` / ``end``）。
        level: 事件等级过滤列表。
        status: True 只保留未结束事件，False 只保留已结束事件。

    Returns:
        过滤后的事件查询集（含 display_level 注解）。
    """
    if search:
        result = result.filter(Q(type__icontains=search) | Q(description__icontains=search))

    if date_range:
        start_date = parse_datetime_as_aware(date_range.get('start')) if date_range.get('start') else None
        end_date = parse_datetime_as_aware(date_range.get('end')) if date_range.get('end') else None
        if start_date and end_date:
            result = result.filter(start_time__range=(start_date, end_date))
        elif start_date:
            result = result.filter(start_time__gte=start_date)
        elif end_date:
            result = result.filter(start_time__lte=end_date)

    result = result.annotate(display_level=Case(
        When(level='', type='节点已连接', then=Value('Info')),
        When(level='', type='节点已断开', then=Value('Warning')),
        default=F('level'),
    ))
    if level:
        result = result.filter(display_level__in=level)

    if status is not None:
        if status:
            result = result.filter(end_time__isnull=True)
        else:
            result = result.filter(end_time__isnull=False)

    return result


async def createEvent(node: Node, type: str, desc: str, level: str = 'Info', end_directly=False) -> Node_Event:
    """创建事件实例。

    Args:
        node: 节点对象。
        type: 事件类型。
        desc: 事件介绍。
        level: 事件等级。
        end_directly: 是否立即停止事件。

    Returns:
        创建的事件实例。
    """
    event = await Node_Event.objects.acreate(
        node=node,
        type=type,
        description=desc,
        level=level,
    )
    if end_directly:
        event.end_time = timezone.now()
        await event.asave()
    return event


async def eventStatusIsStopped(event: Node_Event) -> bool:
    """事件状态是否为已停止。

    Args:
        event: 事件对象。

    Returns:
        已结束返回 True，否则返回 False。
    """
    if event.end_time:
        return True
    return False


async def stopEvent(event: Node_Event) -> Node_Event:
    """停止事件。

    Args:
        event: 事件对象。

    Returns:
        已停止的事件对象（原本已停止时原样返回）。
    """
    if await eventStatusIsStopped(event):
        Log.warning("Event status is Stop")
        return event
    event.end_time = timezone.now()
    await event.asave()
    return event


async def createPhase(event: Node_Event, title: str, data: str = "") -> Node_Event:
    """创建事件步骤。

    Args:
        event: 事件对象。
        title: 步骤标题。
        data: 步骤数据。

    Returns:
        关联了新步骤的事件对象（事件已停止时原样返回）。
    """
    if await eventStatusIsStopped(event):
        Log.warning("Event status is Stop")
        return event
    await sync_to_async(event.phase.add)(await Node_Event.EventPhase.objects.acreate(
        title=title,
        description=data,
    ))
    return event


def event_id_exists(event_id) -> bool:
    """检查事件ID是否存在"""
    return Node_Event.objects.filter(id=event_id).exists()


async def event_id_aexists(event_id) -> bool:
    """检查事件ID是否存在"""
    return await Node_Event.objects.filter(id=event_id).aexists()


def get_event_by_id(event_id) -> Node_Event:
    """使用ID获取事件信息。

    Raises:
        RuntimeError: 事件不存在。
    """
    if not event_id_exists(event_id):
        raise RuntimeError("Event is not exist")
    return Node_Event.objects.get(id=event_id)


async def aget_event_by_id(event_id) -> Node_Event:
    """使用ID获取事件信息。

    Raises:
        RuntimeError: 事件不存在。
    """
    if not await event_id_aexists(event_id):
        raise RuntimeError("Event is not exist")
    return await Node_Event.objects.aget(id=event_id)
