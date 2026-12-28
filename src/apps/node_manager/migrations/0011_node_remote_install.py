"""创建节点远程安装体系：SSH 凭据、安装任务与任务日志三张表。"""

from django.db import migrations, models
import django.db.models.deletion
import src.apps.node_manager.models


class Migration(migrations.Migration):
    """创建 NodeSshCredential、NodeInstallTask、NodeInstallTaskLog 及索引约束。"""

    dependencies = [
        ("node_manager", "0010_alter_node_group"),
        ("user_manager", "0001_initial"),
    ]

    operations = [
        migrations.CreateModel(
            name="NodeSshCredential",
            fields=[
                ("node", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, primary_key=True, related_name="ssh_credential", serialize=False, to="node_manager.node")),
                ("host", models.CharField(max_length=255, verbose_name="SSH 主机")),
                ("port", models.PositiveIntegerField(default=22, verbose_name="SSH 端口")),
                ("username", models.CharField(default="root", max_length=128, verbose_name="SSH 用户名")),
                ("auth_method", models.IntegerField(choices=[(1, "password"), (2, "private_key")], verbose_name="认证方式")),
                ("secret_ciphertext", models.TextField(blank=True, default="", verbose_name="密码或私钥密文")),
                ("passphrase_ciphertext", models.TextField(blank=True, default="", verbose_name="私钥口令密文")),
                ("host_key_sha256", models.CharField(blank=True, default="", max_length=128, verbose_name="主机公钥 SHA256 指纹")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
                ("updated_at", models.DateTimeField(auto_now=True, verbose_name="更新时间")),
            ],
            options={
                "db_table": "node_ssh_credentials",
                "db_table_comment": "节点远程安装 SSH 凭据",
            },
        ),
        migrations.CreateModel(
            name="NodeInstallTask",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("task_id", models.CharField(default=src.apps.node_manager.models.generate_install_task_id, max_length=64, unique=True, verbose_name="任务 ID")),
                ("action", models.IntegerField(choices=[(1, "install"), (2, "reinstall"), (3, "uninstall")], default=1, verbose_name="安装动作")),
                ("status", models.IntegerField(choices=[(1, "pending"), (2, "running"), (3, "success"), (4, "failed"), (5, "canceled"), (6, "waiting_online")], default=1, verbose_name="任务状态")),
                ("allow_unknown_host", models.BooleanField(default=False, verbose_name="允许未知 SSH 主机")),
                ("use_saved_credential", models.BooleanField(default=False, verbose_name="使用已保存凭据")),
                ("enable_docker", models.BooleanField(default=False, verbose_name="安装 Docker")),
                ("python_version", models.CharField(blank=True, default="3.11", max_length=32, verbose_name="Python 版本")),
                ("target_host", models.CharField(blank=True, default="", max_length=255, verbose_name="目标主机")),
                ("target_arch", models.CharField(blank=True, default="", max_length=64, verbose_name="目标架构")),
                ("target_os", models.CharField(blank=True, default="", max_length=64, verbose_name="目标系统")),
                ("batch_id", models.CharField(blank=True, default="", max_length=64, verbose_name="批量安装 ID")),
                ("repair_session_id", models.CharField(blank=True, default="", max_length=64, verbose_name="修复会话 ID")),
                ("error_message", models.TextField(blank=True, default="", verbose_name="错误信息")),
                ("worker_task_id", models.CharField(blank=True, default="", max_length=128, verbose_name="Worker 任务 ID")),
                ("progress_current", models.PositiveIntegerField(default=0, verbose_name="当前进度")),
                ("progress_total", models.PositiveIntegerField(default=0, verbose_name="总进度")),
                ("started_at", models.DateTimeField(blank=True, null=True, verbose_name="开始时间")),
                ("finished_at", models.DateTimeField(blank=True, null=True, verbose_name="完成时间")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
                ("updated_at", models.DateTimeField(auto_now=True, verbose_name="更新时间")),
                ("initiator", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="install_tasks", to="user_manager.user")),
                ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="install_tasks", to="node_manager.node")),
            ],
            options={
                "db_table": "node_install_tasks",
                "db_table_comment": "节点远程安装任务",
            },
        ),
        migrations.CreateModel(
            name="NodeInstallTaskLog",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("sequence", models.PositiveIntegerField(verbose_name="序号")),
                ("step", models.CharField(blank=True, default="", max_length=64, verbose_name="步骤")),
                ("level", models.CharField(default="info", max_length=16, verbose_name="级别")),
                ("message", models.TextField(blank=True, default="", verbose_name="日志内容")),
                ("progress_current", models.PositiveIntegerField(default=0, verbose_name="当前进度")),
                ("progress_total", models.PositiveIntegerField(default=0, verbose_name="总进度")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
                ("task", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="logs", to="node_manager.nodeinstalltask")),
            ],
            options={
                "db_table": "node_install_task_logs",
                "db_table_comment": "节点远程安装任务日志",
                "ordering": ["sequence"],
            },
        ),
        migrations.AddIndex(
            model_name="nodeinstalltask",
            index=models.Index(fields=["node", "-created_at"], name="install_task_node_created_idx"),
        ),
        migrations.AddIndex(
            model_name="nodeinstalltask",
            index=models.Index(fields=["status"], name="node_install_task_status_idx"),
        ),
        migrations.AddIndex(
            model_name="nodeinstalltask",
            index=models.Index(fields=["batch_id"], name="node_install_task_batch_idx"),
        ),
        migrations.AddConstraint(
            model_name="nodeinstalltasklog",
            constraint=models.UniqueConstraint(fields=("task", "sequence"), name="uniq_node_install_task_log_sequence"),
        ),
    ]
