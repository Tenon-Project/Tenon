"""Playbook 默认命令模板播种。

默认模板数据与播种逻辑归属 playbook 模块 service 层；
``management/commands/seed_playbook_templates.py`` 为其薄壳命令入口，
系统启动同步与首装安装管线亦通过本模块补种默认模板。
"""

from __future__ import annotations

from src.apps.group.playbook.models import CommandTemplate
from src.apps.user_manager.models import User
from src.util.logger import Log

DEFAULT_TEMPLATES = [
    {
        "name": "查看系统信息",
        "description": "显示操作系统版本、内核、架构等基本信息",
        "body": (
            "echo '=== 系统信息 ==='\n"
            "uname -a\n"
            "echo ''\n"
            "echo '=== 发行版 ==='\n"
            "cat /etc/os-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null\n"
            "echo ''\n"
            "echo '=== 主机名 ==='\n"
            "hostname\n"
            "echo ''\n"
            "echo '=== 运行时间 ==='\n"
            "uptime"
        ),
        "params_schema": [],
    },
    {
        "name": "查看磁盘使用",
        "description": "显示各挂载点的磁盘使用情况",
        "body": "df -hT | grep -v tmpfs | grep -v devtmpfs",
        "params_schema": [],
    },
    {
        "name": "查看内存使用",
        "description": "显示内存和交换分区使用情况",
        "body": (
            "free -h\n"
            "echo ''\n"
            "echo '=== 内存详情 ==='\n"
            "cat /proc/meminfo | head -10"
        ),
        "params_schema": [],
    },
    {
        "name": "查看进程TOP",
        "description": "按内存或CPU排序显示前N个进程",
        "body": "ps aux --sort=-${sort_by} | head -n ${count}",
        "params_schema": [
            {"name": "sort_by", "type": "choice", "required": True, "default": "%mem", "choices": ["%mem", "%cpu"], "description": "排序方式"},
            {"name": "count", "type": "int", "required": False, "default": "20", "description": "显示行数"},
        ],
    },
    {
        "name": "检查端口占用",
        "description": "查看指定端口的监听状态",
        "body": "ss -tlnp | grep ':${port}' || echo '端口 ${port} 未被监听'",
        "params_schema": [
            {"name": "port", "type": "string", "required": True, "description": "端口号"},
        ],
    },
    {
        "name": "重启系统服务",
        "description": "重启指定的 systemd 服务",
        "body": (
            "systemctl restart ${service_name}\n"
            "sleep 2\n"
            "systemctl status ${service_name} --no-pager"
        ),
        "params_schema": [
            {"name": "service_name", "type": "string", "required": True, "description": "服务名称（如 nginx, docker）"},
        ],
    },
    {
        "name": "查看服务状态",
        "description": "查看指定 systemd 服务的运行状态",
        "body": (
            "systemctl status ${service_name} --no-pager\n"
            "systemctl is-active ${service_name}"
        ),
        "params_schema": [
            {"name": "service_name", "type": "string", "required": True, "description": "服务名称"},
        ],
    },
    {
        "name": "查看系统日志",
        "description": "查看 journalctl 最近日志",
        "body": "journalctl -u ${service_name} --no-pager -n ${lines} --since '${since}'",
        "params_schema": [
            {"name": "service_name", "type": "string", "required": True, "description": "服务名称"},
            {"name": "lines", "type": "int", "required": False, "default": "50", "description": "显示行数"},
            {"name": "since", "type": "string", "required": False, "default": "1 hour ago", "description": "起始时间"},
        ],
    },
    {
        "name": "清理临时文件",
        "description": "清理指定天数前的临时文件",
        "body": (
            "find ${target_dir} -type f -mtime +${days} -ls\n"
            "find ${target_dir} -type f -mtime +${days} -delete\n"
            "echo '清理完成'"
        ),
        "params_schema": [
            {"name": "target_dir", "type": "path", "required": True, "default": "/tmp", "description": "目标目录"},
            {"name": "days", "type": "int", "required": False, "default": "7", "description": "保留天数"},
        ],
    },
    {
        "name": "备份目录",
        "description": "将指定目录打包压缩备份到指定位置",
        "body": (
            'BACKUP_NAME="backup_${node.name}_${date}.tar.gz"\n'
            "tar czf ${backup_dir}/${BACKUP_NAME} ${source_dir}\n"
            "ls -lh ${backup_dir}/${BACKUP_NAME}\n"
            'echo "备份完成: ${backup_dir}/${BACKUP_NAME}"'
        ),
        "params_schema": [
            {"name": "source_dir", "type": "path", "required": True, "description": "源目录"},
            {"name": "backup_dir", "type": "path", "required": False, "default": "/tmp/backups", "description": "备份目录"},
        ],
    },
    {
        "name": "检查网络连通性",
        "description": "测试到指定主机的网络连通性",
        "body": (
            "ping -c ${count} -W ${timeout} ${host}\n"
            "echo ''\n"
            "echo '=== DNS 解析 ==='\n"
            "nslookup ${host} 2>/dev/null || host ${host} 2>/dev/null"
        ),
        "params_schema": [
            {"name": "host", "type": "string", "required": True, "description": "目标主机"},
            {"name": "count", "type": "int", "required": False, "default": "4", "description": "Ping 次数"},
            {"name": "timeout", "type": "int", "required": False, "default": "5", "description": "超时秒数"},
        ],
    },
    {
        "name": "查看网络连接",
        "description": "显示当前网络连接状态统计",
        "body": (
            "echo '=== 连接状态统计 ==='\n"
            "ss -s\n"
            "echo ''\n"
            "echo '=== 监听端口 ==='\n"
            "ss -tlnp"
        ),
        "params_schema": [],
    },
    {
        "name": "查看节点基础信息",
        "description": "显示节点的运行环境、IP、负载等综合信息",
        "body": (
            "echo '=== 节点: ${node.name} (${node.uuid}) ==='\n"
            "echo ''\n"
            "echo '--- 系统 ---'\n"
            "uname -a\n"
            "echo ''\n"
            "echo '--- IP 地址 ---'\n"
            "ip -4 addr show | grep inet | grep -v 127.0.0.1\n"
            "echo ''\n"
            "echo '--- 负载 ---'\n"
            "uptime\n"
            "echo ''\n"
            "echo '--- 内存 ---'\n"
            "free -h\n"
            "echo ''\n"
            "echo '--- 磁盘 ---'\n"
            "df -h /"
        ),
        "params_schema": [],
    },
]


def _get_system_user() -> User | None:
    """获取模板属主用户：优先库中首个用户，其次 id=1。

    Returns:
        选中的 User 实例，库中无用户时返回 None。
    """
    user = User.objects.order_by("id").first()
    if user:
        return user
    return User.objects.filter(id=1).first()


def seed_default_templates() -> tuple[int, int]:
    """填充默认命令模板。

    按 ``name`` 做 ``get_or_create``，幂等可重复执行；已存在的模板
    （含管理员手工修改过的模板）不会被覆盖。

    Returns:
        二元组 (新建数, 跳过数)。
    """
    owner = _get_system_user()
    if not owner:
        Log.warning("seed_default_templates: 未找到系统用户，模板 owner 将为空")

    created_count = 0
    skipped_count = 0

    for tpl in DEFAULT_TEMPLATES:
        _, created = CommandTemplate.objects.get_or_create(
            name=tpl["name"],
            defaults={
                "description": tpl["description"],
                "body": tpl["body"],
                "params_schema": tpl["params_schema"],
                "owner": owner,
            },
        )
        if created:
            created_count += 1
        else:
            skipped_count += 1

    return created_count, skipped_count
