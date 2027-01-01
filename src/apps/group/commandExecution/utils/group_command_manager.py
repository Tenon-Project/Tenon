import asyncio
import os.path

from asgiref.sync import sync_to_async
from django.apps import apps
from django.core.cache import cache

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.events.bus import default_event_bus
from src.apps.group.commandExecution.models import ClusterExecuteResult, ClusterExecute
from src.apps.group.events import ClusterEventTypes
from src.apps.group.group_task.utils import group_task_util
from src.apps.node_manager.models import Node
from src.util.logger import Log


async def _cache_get(key):
    """异步获取缓存值。"""
    return await asyncio.to_thread(cache.get, key)


async def _cache_set(key, value, timeout=0):
    """异步设置缓存值。"""
    await asyncio.to_thread(cache.set, key, value, timeout)


def _persist_command_chunk(
    *,
    task_uuid: str,
    node_uuid: str,
    stream: str,
    line: str,
    seq: int | None,
    raw_timestamp: object,
) -> None:
    """将集群命令输出分块持久化至统一业务日志后端（500 条实时缓存裁剪前执行）。"""
    import uuid as _uuid
    from datetime import datetime, timezone as _tz
    from src.apps.core.business_logs.contracts import LogEventV1, LogScope
    from src.apps.core.business_logs.service import BusinessLogService

    try:
        now = datetime.now(_tz.utc)
        if isinstance(raw_timestamp, (int, float)):
            occurred = datetime.fromtimestamp(float(raw_timestamp), tz=_tz.utc)
        else:
            occurred = now
        event_id = str(
            _uuid.uuid5(
                _uuid.NAMESPACE_URL,
                f"tenon:cmd:{task_uuid}:{node_uuid}:{stream}:{seq if seq is not None else now.timestamp()}",
            )
        )
        ev = LogEventV1(
            event_id=event_id,
            owner="command_execution",
            scope_id=task_uuid,
            kind="command_output",
            occurred_at=occurred,
            accepted_at=now,
            resource_type="node",
            resource_id=node_uuid,
            execution_id=f"{task_uuid}:{node_uuid}",
            stream=stream,
            seq=seq,
            record_type="fragment",
            body=(line if line.endswith("\n") else f"{line}\n").encode("utf-8"),
        )
        BusinessLogService().append_batch(
            LogScope(owner="command_execution", scope_id=task_uuid, is_system=True),
            [ev],
            prefer_queue=False,
            fallback_to_staging=True,
        )
    except Exception as exc:
        Log.warning(f"[CommandExec] 持久化命令输出分块失败 task={task_uuid}: {type(exc).__name__}")


def _publish_cluster_command_event(event_type: str, task_uuid: str, node_uuid: str, payload: dict) -> None:
    """同步发布集群命令领域事件。"""
    import uuid as _uuid
    from django.utils import timezone

    event_payload = {
        'task_uuid': task_uuid,
        'node_uuid': node_uuid,
        **payload,
    }
    default_event_bus.publish(DomainEvent(
        event_id=str(_uuid.uuid4()),
        event_type=event_type,
        occurred_at=timezone.now(),
        actor=None,
        payload=event_payload,
        aggregate_type="ClusterExecute",
        aggregate_id=task_uuid,
    ))


async def _publish_cluster_command_event_async(
    event_type: str,
    task_uuid: str,
    node_uuid: str,
    payload: dict,
) -> None:
    """异步发布集群命令领域事件。"""
    try:
        await sync_to_async(_publish_cluster_command_event, thread_sensitive=False)(
            event_type,
            task_uuid,
            node_uuid,
            payload,
        )
    except Exception as exc:
        Log.warning(f"发布集群命令事件失败 type={event_type} task={task_uuid}: {exc}")


class GroupCommandManager:
    """
    集群指令管理器
    """
    __node_uuid = None
    __save_base_dir: str
    __redis_key: str = 'group_command_run_'
    __map: dict[str, dict]

    def __init__(self, node_uuid):
        """初始化集群指令管理器。"""
        self.__node_uuid: int = node_uuid
        self.__save_base_dir = apps.get_app_config('node_manager').group_command_result_save_dir
        self.__map = {}

    async def start(self, data: dict):
        """开始执行集群命令，初始化运行态与结果文件。"""
        uuid = data.get('uuid')
        if not uuid:
            raise Exception('集群指令运行时UUID为空')
        result_uuid = group_task_util.by_key_get_uuid(
            uuid + self.__node_uuid
        )
        Log.debug(f'节点UUID：{self.__node_uuid},指令结果为UUID:{result_uuid}')
        file_path = os.path.join(
            os.getcwd(),
            self.__save_base_dir,
            str(result_uuid)
        )

        self.__map[str(result_uuid)] = {
            'file_path': file_path,
            'data': data
        }
        await asyncio.to_thread(cache.set, f'{self.__redis_key}{uuid}', data, 60)

    async def runtime(self, data: dict):
        """处理集群命令运行时输出，写入结果文件并发布事件。"""
        if not await self._check(data):
            return
        uuid = data.get('uuid')
        map_data = self.__map.get(str(group_task_util.by_key_get_uuid(uuid + self.__node_uuid)))
        if not map_data:
            Log.debug(f'集群指令运行态不存在:{uuid}')
            return
        file_path = map_data.get('file_path')
        line = data.get('line')
        Log.debug(f"[CommandExec] 处理 {data.get('action')} node={self.__node_uuid} payload_keys={len(map_data)}")
        if line:
            await asyncio.to_thread(group_task_util.write_file, file_path, f'{line}\n')
        await asyncio.to_thread(cache.set, f'{self.__redis_key}{uuid}', data, 60)
        await _publish_cluster_command_event_async(
            ClusterEventTypes.CLUSTER_COMMAND_OUTPUT,
            uuid,
            self.__node_uuid,
            {'line': line},
        )

    async def stdout_chunk(self, data: dict):
        """处理集群命令标准输出分块：裁剪前先写入 business_logs 历史，再更新实时窗口。"""
        if not await self._check(data):
            return
        uuid = data.get('uuid')
        line = data.get('line', '')
        seq = data.get('seq')
        stream = str(data.get('stream') or 'stdout')
        timestamp = data.get('timestamp')
        await sync_to_async(_persist_command_chunk, thread_sensitive=False)(
            task_uuid=str(uuid),
            node_uuid=str(self.__node_uuid),
            stream=stream if stream in {'stdout', 'stderr'} else 'stdout',
            line=str(line),
            seq=int(seq) if seq is not None else None,
            raw_timestamp=timestamp,
        )
        key = f'sm:command_stream:{uuid}'
        chunks = await _cache_get(key) or []
        chunks.append({
            'node_uuid': self.__node_uuid,
            'line': line,
            'seq': seq,
            'timestamp': timestamp,
            'stream': stream,
        })
        await _cache_set(key, chunks[-500:], 300)

    async def stop(self, data: dict):
        """处理集群命令停止事件，保存执行结果并清理事件。"""
        if not await self._check(data):
            return
        uuid = data.get('uuid')
        map_data = self.__map.get(str(group_task_util.by_key_get_uuid(uuid + self.__node_uuid)))
        if not map_data:
            Log.warning(f'集群指令停止事件缺少运行态:{uuid}')
            return
        file_path = map_data.get('file_path')
        code = data.get('code')
        error = data.get('error')
        timestamp = data.get('timestamp')
        duration_ms = data.get('duration_ms')
        output_hash = data.get('stdout_hash') or data.get('output_hash') or ''
        stderr_excerpt = (data.get('stderr_excerpt') or error or '')[:1024]
        await asyncio.to_thread(group_task_util.write_file, file_path, f'[进程返回值{code}]')
        if error:
            await asyncio.to_thread(group_task_util.write_file, file_path, f'\n[执行命令时发生错误{error}]')
        result_uuid = group_task_util.by_key_get_uuid(uuid + self.__node_uuid)
        await ClusterExecuteResult.objects.aupdate_or_create(
            result_uuid=result_uuid,
            defaults={
                'node': await Node.objects.aget(uuid=self.__node_uuid),
                'task': await ClusterExecute.objects.aget(uuid=uuid),
                'status_code': code,
                'timestamp': timestamp,
                'duration_ms': duration_ms,
                'output_hash': output_hash,
                'stderr_excerpt': stderr_excerpt,
            },
        )
        request_id = data.get('request_id')
        if request_id:
            from src.apps.core.realtime.pending_result import pending_result_store
            await asyncio.to_thread(pending_result_store.resolve, str(request_id), {
                'status_code': code,
                'code': code,
                'duration_ms': duration_ms or 0,
                'output_hash': output_hash,
                'stderr_excerpt': stderr_excerpt,
            })
        await asyncio.to_thread(cache.delete, f'{self.__redis_key}{uuid}')
        self.__map.pop(str(group_task_util.by_key_get_uuid(uuid + self.__node_uuid)), None)
        await _publish_cluster_command_event_async(
            ClusterEventTypes.CLUSTER_COMMAND_COMPLETED,
            uuid,
            self.__node_uuid,
            {
                'code': code,
                'error': error,
                'timestamp': timestamp,
            },
        )

    async def _check(self, data: dict):
        """校验集群命令运行态是否存在。"""
        uuid = data.get('uuid')
        if not uuid:
            raise Exception('集群指令运行时UUID为空')
        map_data = self.__map.get(str(group_task_util.by_key_get_uuid(uuid + self.__node_uuid)))
        if not map_data:
            Log.debug('这个指令不存在:' + uuid)
            return False
        cache_data = await asyncio.to_thread(cache.get, f'{self.__redis_key}{uuid}')
        if not cache_data:
            Log.debug('指令不存在或运行超时:' + uuid)
            return False
        return True

    async def abort_all(self, reason: str = '节点断开'):
        """节点连接断开时为仍在运行的集群命令写入中断结果。"""
        for result_uuid, map_data in list(self.__map.items()):
            data = map_data.get('data') or {}
            uuid = data.get('uuid')
            try:
                file_path = map_data.get('file_path')
                if file_path:
                    await asyncio.to_thread(group_task_util.write_file, file_path, f'\n[执行命令时发生错误{reason}]')
                await ClusterExecuteResult.objects.acreate(
                    result_uuid=result_uuid,
                    node=await Node.objects.aget(uuid=self.__node_uuid),
                    task=await ClusterExecute.objects.aget(uuid=uuid),
                    status_code=-1,
                    timestamp=data.get('timestamp'),
                )
                await asyncio.to_thread(cache.delete, f'{self.__redis_key}{uuid}')
            except Exception as e:
                Log.error(f"关闭集群命令运行态失败: {e}")
            finally:
                self.__map.pop(result_uuid, None)
