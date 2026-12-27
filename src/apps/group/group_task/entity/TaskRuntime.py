"""定时集群任务的运行期上下文。"""
from io import TextIOWrapper

from src.apps.group.group_task.models import Group_Task_Audit


class TaskRuntime:
    """承载一次定时任务执行的审计记录、结果流与路径上下文。"""

    group_task_audit: Group_Task_Audit = None
    result_uuid = None
    task_dir = None
    start_time = None
    file_stream: TextIOWrapper = None
    file_path = None
    task_uuid = None

    def __init__(
            self,
            group_task_audit: Group_Task_Audit,
            result_uuid,
            task_dir,
            start_time,
            file_stream,
            file_path,
            task_uuid=None,
    ):
        """初始化任务运行期上下文。

        Args:
            group_task_audit: 本次执行的审计记录。
            result_uuid: 结果文件标识。
            task_dir: 任务工作目录。
            start_time: 任务开始时间。
            file_stream: 结果文件写入流。
            file_path: 结果文件路径。
            task_uuid: 可选的任务 UUID。
        """
        self.group_task_audit = group_task_audit
        self.result_uuid = result_uuid
        self.task_dir = task_dir
        self.start_time = start_time
        self.file_stream = file_stream
        self.file_path = file_path
        self.task_uuid = task_uuid
