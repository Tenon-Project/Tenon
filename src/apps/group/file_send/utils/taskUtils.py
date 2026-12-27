from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList
from src.apps.node_manager.models import Node


def exists_task_by_uuid(uuid):
    """判断分发任务是否存在。"""
    return File_DistributionTask.objects.filter(uuid=uuid).exists()

async def aexists_task_by_uuid(uuid):
    """异步判断分发任务是否存在。"""
    return File_DistributionTask.objects.filter(uuid=uuid).aexists()


def get_task_by_uuid(uuid):
    """
    通过UUID获取任务实例
    """
    return File_DistributionTask.objects.get(uuid=uuid)

async def aget_task_by_uuid(uuid):
    """
    通过UUID获取任务实例
    """
    return File_DistributionTask.objects.aget(uuid=uuid)

def get_task_file_list(task: File_DistributionTask):
    """
    获取任务文件列表
    """
    return FileDistribution_FileList.FileName.objects.filter(task=task)

def exists_file_by_task(task: File_DistributionTask, file_hash: str):
    """
    检查任务下是否有该文件
    """
    return task.files.all().filter(file_hash=file_hash).exists()

def get_task_file_name(task: File_DistributionTask, file_hash: str) -> str | None:
    """
    根据任务获取对应的文件名
    """
    return (
        FileDistribution_FileList.objects.filter(
            file_hash=file_hash,
            file_name__task=task,
        )
        .values_list("file_name__name", flat=True)
        .first()
    )

def exists_node_in_task(task: File_DistributionTask, node: Node):
    """判断节点是否在任务的分发进度列表中。"""
    return task.progress.filter(node=node).exists()
