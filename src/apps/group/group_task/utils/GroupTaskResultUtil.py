import asyncio
import os.path

from django.apps import apps
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from src.apps.group.group_task.entity.TaskRuntime import TaskRuntime
from src.apps.group.group_task.models import GroupTask, Group_Task_Audit
from src.apps.group.group_task.utils import group_task_util
from src.apps.node_manager.models import Node
from src.util.logger import Log
from src.util.datetime_utils import datetime_from_unix_timestamp


class GroupTaskResultUtil:
    """
    节点执行结果对象，用于处理任务执行结果
    """
    __node_uuid = None
    __save_base_dir: str = 'data'
    __map: dict

    def __init__(self, node_uuid):
        """绑定节点 UUID 并初始化进程运行时映射表。"""
        self.__node_uuid = node_uuid
        self.__map = {}

    def __cache_key(self, task_uuid: str, process_id: str) -> str:
        """构造任务执行开始时间的缓存键（任务 + 节点 + 进程标记）。"""
        return f'group_task_executing_{task_uuid}_{self.__node_uuid}_{process_id}'

    async def handle_task_start(self, data: dict):
        """处理节点上报的任务开始事件。

        校验事件数据后创建输出目录、审计记录与执行批次，并登记进程运行时；
        执行次数耗尽时静默跳过，任务不存在或时间戳非法时抛 ValueError。

        Args:
            data: 节点上报的事件数据，需包含 uuid（任务）、timestamp（开始时间）
                与 mark（进程标记）。
        """
        task_uuid = data.get('uuid')
        start_timestamp = data.get('timestamp')
        process_id = data.get('mark')
        if not task_uuid:
            raise ValueError('任务uuid 不能为空')
        if not process_id:
            raise ValueError('任务进程标记不能为空')
        try:
            start_time = datetime_from_unix_timestamp(start_timestamp)
        except (TypeError, ValueError, OverflowError, OSError) as exc:
            raise ValueError('任务开始时间戳不合法') from exc
        self.__save_base_dir = apps.get_app_config('node_manager').group_task_result_save_dir
        task_dir = os.path.join(
            os.getcwd(),
            self.__save_base_dir,
            task_uuid,
            self.__node_uuid
        )
        await asyncio.to_thread(os.makedirs, task_dir, exist_ok=True)
        result_uuid = group_task_util.by_key_get_uuid(
            task_uuid + self.__node_uuid + process_id
        )
        # 先加行锁检查执行次数，避免并发下多个节点同时通过检查
        from asgiref.sync import sync_to_async
        task_ok = await sync_to_async(
            self._check_exec_count_and_lock, thread_sensitive=True
        )(task_uuid)
        if not task_ok:
            return
        task = await GroupTask.objects.filter(uuid=task_uuid).afirst()
        if not task:
            raise ValueError(f'任务不存在:{task_uuid}')
        audit = None
        node = await Node.objects.aget(uuid=self.__node_uuid)
        # 节点自定时路径不经过 worker，Batch 建/关联在此收口：
        # 复用当前轮尚未收敛的批次（多节点并行上报时首个节点建批、后续加入），
        # 没有活跃批次则开新轮。批次收敛与完成事件由调度任务
        # sweep_group_task_batches 负责（见 services/batch_finalize.py）。
        from src.apps.group.group_task.models import GroupTaskRunBatch
        batch = await sync_to_async(
            self._resolve_current_batch, thread_sensitive=True
        )(task)
        audit = await Group_Task_Audit.objects.acreate(
            group_task=task, node=node, start_time=start_time,
            end_time=None, uuid=result_uuid, run_batch=batch,
        )
        await asyncio.to_thread(cache.set, self.__cache_key(task_uuid, process_id), start_time, 60)
        file_path = os.path.join(task_dir, str(result_uuid))
        file_stream = None
        self.__map[process_id] = TaskRuntime(
            audit,
            result_uuid,
            task_dir,
            start_time,
            file_stream,
            file_path,
            task_uuid=task_uuid,
        )

    @staticmethod
    def _resolve_current_batch(task: GroupTask) -> "GroupTaskRunBatch | None":
        """解析/创建任务当前轮次的执行批次。

        一个任务同一时间只有一个未完成批次：多节点并行上报 ``process_start``
        时，首个到达者创建批次，后续节点经行锁判定后复用。批次留存至
        ``sweep_group_task_batches`` 聚合完成后置 ``completed_at``。

        新建批次（开新轮）时在同一行锁事务内消耗一次 ``exec_count``：
        执行次数是"剩余轮次配额"，节点自定路径不经过 worker，以此处
        为唯递减点（多节点同轮并发只建一批、只扣一次）。
        """
        from src.apps.group.group_task.models import GroupTaskRunBatch

        with transaction.atomic():
            locked_task = GroupTask.objects.select_for_update().get(pk=task.pk)
            active = GroupTaskRunBatch.objects.filter(
                group_task=locked_task, completed_at__isnull=True
            ).first()
            if active is not None:
                return active
            # 开新轮：同一行锁事务内消耗一次执行次数配额（节点自定时
            # 路径的唯一递减点，多节点同轮并发只建一批、只扣一次）。
            # 已持有 locked_task（select_for_update 行锁）。
            from src.apps.group.group_task.services.run_protection import (
                consume_exec_count_of_row,
            )

            consume_exec_count_of_row(locked_task)
            return GroupTaskRunBatch.objects.create(
                group_task=locked_task, trigger_source="cron"
            )

    @staticmethod
    def _check_exec_count_and_lock(task_uuid: str) -> bool:
        """原子检查 exec_count 并在必要时禁用任务。

        返回 True 表示任务可以继续执行；False 表示执行次数已耗尽。
        """
        with transaction.atomic():
            task = GroupTask.objects.select_for_update().filter(uuid=task_uuid).first()
            if not task:
                raise ValueError(f'任务不存在:{task_uuid}')
            if task.exec_count is not None and int(task.exec_count) <= 0:
                task.enable = False
                task.save(update_fields=['enable'])
                Log.warning(
                    f'任务:{task.name}执行次数为{task.exec_count},已执行完成,并关闭任务!'
                )
                return False
        return True

    async def handle_task_output(self, data: dict):
        """
        处理任务输出时
        """
        task_uuid = data.get('uuid')
        process_id = data.get('mark')
        start_time = await asyncio.to_thread(cache.get, self.__cache_key(task_uuid, process_id))
        m: TaskRuntime = self.__map.get(process_id)
        if not m:
            Log.warning(f"任务输出事件缺少运行时: task={task_uuid} process={process_id}")
            return
        if not start_time:
            m.group_task_audit.status = 'error'
            m.group_task_audit.end_time = timezone.now()
            await m.group_task_audit.asave()
            self.__map.pop(process_id, None)
            Log.warning(f"任务输出事件已超时: task={task_uuid} process={process_id}")
            return
        await asyncio.to_thread(cache.set, self.__cache_key(task_uuid, process_id), start_time, 60)
        line = data.get('line')
        if line:
            await asyncio.to_thread(group_task_util.write_file, m.file_path, f'{line}\n')

    async def handle_task_stop(self, data: dict):
        """
        处理任务停止时
        """
        task_uuid = data.get('uuid')
        process_id = data.get('mark')
        code = data.get('code')
        error = data.get('error')
        timestamp = data.get('timestamp')
        m: TaskRuntime = self.__map.get(process_id)
        if not m:
            Log.warning(f"任务停止事件缺少运行时: task={task_uuid} process={process_id}")
            return
        await asyncio.to_thread(group_task_util.write_file, m.file_path, f"[进程返回值:{code}]")
        if error:
            await asyncio.to_thread(group_task_util.write_file, m.file_path, f'\n执行命令时发生错误:{error}')
        m.group_task_audit.status = code
        m.group_task_audit.end_time = datetime_from_unix_timestamp(timestamp)
        await m.group_task_audit.asave()
        await asyncio.to_thread(cache.delete, self.__cache_key(task_uuid, process_id))
        self.__map.pop(process_id, None)

    async def abort_all(self, reason: str = '节点断开'):
        """节点连接断开时关闭仍在运行的任务审计，避免任务永久停留在运行态。"""
        for process_id, runtime in list(self.__map.items()):
            try:
                await asyncio.to_thread(group_task_util.write_file, runtime.file_path, f"\n[任务中断:{reason}]")
                runtime.group_task_audit.status = -1
                runtime.group_task_audit.end_time = timezone.now()
                await runtime.group_task_audit.asave()
            except Exception as e:
                Log.error(f"关闭任务运行态失败: {e}")
            finally:
                task_uuid = runtime.task_uuid
                if task_uuid:
                    await asyncio.to_thread(cache.delete, self.__cache_key(task_uuid, process_id))
                self.__map.pop(process_id, None)
