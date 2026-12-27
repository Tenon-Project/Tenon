"""数据大屏缓存键定义：节点/用户统计计数与告警类型键。"""


class ScreenCacheKey:
    """
    缓存键
    """

    class AlarmKey:
        """
        告警类型键
        """
        cpu = 'cpu'
        memory = 'memory'
        disk = 'disk'
        network = 'network'

    node_count = 'screen:node_count'
    user_count = 'screen:user_count'
    on_line_count = 'screen:node_on_line_count'
    alarm_count = 'screen:node_alarming_count'
    tasking_count = 'screen:node_tasking_count'

    alarm_key = AlarmKey()
