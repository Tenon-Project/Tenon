"""旧版 V1 集群文件分发的批量持久化。"""

from django.db import IntegrityError, connection

from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList
from src.apps.node_manager.models import Node_BaseInfo

_BATCH_SIZE = 500


def _batches(items):
    """分块以限制单次 SQL 参数与写入行数。"""
    for start in range(0, len(items), _BATCH_SIZE):
        yield items[start:start + _BATCH_SIZE]


def _create_with_ids(model, rows):
    """批量创建并返回带主键的行；不支持 RETURNING 的后端保持原逐行语义。"""
    if not rows:
        return rows
    if connection.features.can_return_rows_from_bulk_insert:
        return model.objects.bulk_create(rows, batch_size=_BATCH_SIZE)
    for row in rows:
        row.save(force_insert=True)
    return rows


def create_progress(task: File_DistributionTask, nodes):
    """使用集群成员查询中预加载的基础信息，批量建立每节点进度。"""
    progress = File_DistributionTask.Progress
    rows = []
    for node in nodes:
        try:
            info = node.node_baseinfo
        except Node_BaseInfo.DoesNotExist:
            status = "Failure"
        else:
            status = "Activity" if info.online else "Offline"
        rows.append(progress(node=node, status=status))
    for batch in _batches(rows):
        task.progress.add(*_create_with_ids(progress, batch))


def associate_files(task: File_DistributionTask, user, files):
    """按哈希复用文件事实、逐文件保留名称映射，在调用方事务内批量关联。"""
    file_model = FileDistribution_FileList
    hash_rows = {}
    for hashes in _batches(sorted({file["hash"] for file in files})):
        if connection.vendor in ("postgresql", "sqlite"):
            rows = file_model.objects.in_bulk(hashes, field_name="file_hash")
            missing = [key for key in hashes if key not in rows]
            if missing:
                # 唯一哈希约束处理并发插入，重新读取已存在或新建的事实。
                file_model.objects.bulk_create(
                    [file_model(file_hash=key, uploader=user) for key in missing],
                    ignore_conflicts=True, batch_size=_BATCH_SIZE,
                )
                rows.update(file_model.objects.in_bulk(missing, field_name="file_hash"))
                if len(rows) != len(hashes):
                    raise IntegrityError("文件分发哈希事实创建不完整")
        else:
            # MySQL 的 IGNORE 可能吞掉其他写入错误；其兼容路径保留数据库
            # 自身排序规则并使用原子 get_or_create。
            rows = {
                key: file_model.objects.get_or_create(file_hash=key, defaults={"uploader": user})[0]
                for key in hashes
            }
        hash_rows.update(rows)
        task.files.add(*rows.values())

    name_model = file_model.FileName
    association = file_model.file_name.through
    for batch in _batches(files):
        names = _create_with_ids(name_model, [name_model(name=file["file_name"], task=task) for file in batch])
        association.objects.bulk_create([
            association(filedistribution_filelist_id=hash_rows[file["hash"]].pk, filename_id=name.pk)
            for file, name in zip(batch, names)
        ], batch_size=_BATCH_SIZE)
