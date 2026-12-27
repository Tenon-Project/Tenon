"""生成模拟旧 schema 的测试数据，用于验证迁移流程。

生成内容：
- 3 个权限组（super_admin、admin、user）及 1 个禁用组
- 权限项（从 manifest 同步）
- 5 个测试用户（分别属于不同权限组）
- 3 个节点组（含空组）
- 6 个测试节点（分配到不同组）
- 组用户访问策略
"""
from django.core.management.base import BaseCommand
from src.apps.command_tool.migration_tools import (
    LegacyPermissionGroup,
    LegacyPermissionItem,
    LegacyUser,
    create_legacy_permission_schema,
    seed_legacy_permission_tables,
)
from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
from src.apps.user_manager.models import User
from src.apps.node_manager.models import Node
from src.apps.group.manager.models import Node_Group, Group_User_Permission
from src.util.passwordUtils import encrypt_password


class Command(BaseCommand):
    """生成模拟旧权限表与节点组访问数据的测试夹具。"""

    help = "生成模拟旧 schema 的测试数据"

    def add_arguments(self, parser):
        """注册可选的 ``--clean`` 标志。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument("--clean", action="store_true", help="先清空再生成")

    def handle(self, *args, **options):
        """创建旧 schema 表并写入迁移测试夹具数据。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``clean`` 的已解析命令选项。
        """
        create_legacy_permission_schema()

        if options["clean"]:
            self.stdout.write("清空旧数据...")
            User.objects.all().delete()
            Node.objects.all().delete()
            Node_Group.objects.all().delete()
            LegacyUser.objects.all().delete()
            LegacyPermissionGroup.objects.all().delete()
            LegacyPermissionItem.objects.all().delete()

        self.stdout.write("同步权限项...")
        seed_legacy_permission_tables()
        perm_count = LegacyPermissionItem.objects.count()
        self.stdout.write(f"  权限项: {perm_count}")

        self.stdout.write("创建权限组...")
        all_perms = list(LegacyPermissionItem.objects.all())

        super_group, _ = LegacyPermissionGroup.objects.get_or_create(
            name="超级管理员(super_admin)", defaults={"disable": False}
        )
        super_group.permissions.set(all_perms)

        admin_group, _ = LegacyPermissionGroup.objects.get_or_create(
            name="管理员(admin)", defaults={"disable": False}
        )
        admin_perms = LegacyPermissionItem.objects.exclude(permission="all")
        admin_group.permissions.set(admin_perms)

        user_group, _ = LegacyPermissionGroup.objects.get_or_create(
            name="普通用户(user)", defaults={"disable": False}
        )
        view_perms = LegacyPermissionItem.objects.filter(permission__in=["node.view"])
        user_group.permissions.set(view_perms)

        disabled_group, _ = LegacyPermissionGroup.objects.get_or_create(
            name="已禁用组(disabled)", defaults={"disable": True}
        )
        disabled_group.permissions.set(view_perms)

        self.stdout.write(f"  权限组: {LegacyPermissionGroup.objects.count()}")

        self.stdout.write("创建用户...")
        users_data = [
            ("admin", "管理员", "admin@test.local", super_group),
            ("editor", "编辑者", "editor@test.local", admin_group),
            ("viewer", "查看者", "viewer@test.local", user_group),
            ("operator", "操作员", "operator@test.local", admin_group),
            ("disabled_user", "禁用用户", "disabled@test.local", disabled_group),
        ]
        for username, realname, email, group in users_data:
            hashed, salt = encrypt_password("TestPass123!")
            LegacyUser.objects.get_or_create(
                userName=username,
                defaults={
                    "realName": realname,
                    "email": email,
                    "password": hashed,
                    "passwordSalt": salt,
                    "permission": group,
                    "isNewUser": False,
                    "disable": (group == disabled_group),
                },
            )
        self.stdout.write(f"  用户: {LegacyUser.objects.count()}")

        self.stdout.write("创建节点组...")
        admin_user = User.objects.get(userName="admin")
        group_a, _ = Node_Group.objects.get_or_create(
            name="生产环境", defaults={"description": "生产服务器", "leader": admin_user}
        )
        group_b, _ = Node_Group.objects.get_or_create(
            name="测试环境", defaults={"description": "测试服务器", "leader": admin_user}
        )
        group_c, _ = Node_Group.objects.get_or_create(
            name="空组(无节点)", defaults={"description": "用于测试空组迁移", "leader": admin_user}
        )
        self.stdout.write(f"  节点组: {Node_Group.objects.count()}")

        self.stdout.write("创建组访问策略...")
        perm_ab, _ = Group_User_Permission.objects.get_or_create(
            monday=True, tuesday=True, wednesday=True, thursday=True,
            friday=True, saturday=True, sunday=True,
            start_time="00:00", end_time="23:59",
        )
        perm_ab.user_list.add(User.objects.get(userName="editor"))
        perm_ab.user_list.add(User.objects.get(userName="viewer"))
        group_a.user_permission.add(perm_ab)
        group_b.user_permission.add(perm_ab)

        self.stdout.write("创建节点...")
        nodes_data = [
            ("prod-web-01", "生产Web服务器1", group_a, admin_user),
            ("prod-web-02", "生产Web服务器2", group_a, admin_user),
            ("prod-db-01", "生产数据库", group_a, editor_user := User.objects.get(userName="editor")),
            ("test-app-01", "测试应用服务器", group_b, admin_user),
            ("test-app-02", "测试应用服务器2", group_b, viewer_user := User.objects.get(userName="viewer")),
            ("standalone-01", "独立节点(无组)", None, admin_user),
        ]
        for name, desc, group, creator in nodes_data:
            hashed, salt = encrypt_password("test-token-secret")
            node, _ = Node.objects.get_or_create(
                name=name,
                defaults={
                    "description": desc,
                    "token_hash": hashed,
                    "token_salt": salt,
                    "creator": creator,
                    "group": group,
                },
            )
        self.stdout.write(f"  节点: {Node.objects.count()}")

        self.stdout.write("")
        self.stdout.write(self.style.SUCCESS("测试数据生成完成:"))
        self.stdout.write(f"  权限项: {LegacyPermissionItem.objects.count()}")
        self.stdout.write(f"  权限组: {LegacyPermissionGroup.objects.count()}")
        for g in LegacyPermissionGroup.objects.all():
            perms = list(g.permissions.values_list("permission", flat=True))
            self.stdout.write(f"    {g.name}: {perms}")
        self.stdout.write(f"  用户: {LegacyUser.objects.count()}")
        for u in LegacyUser.objects.all():
            self.stdout.write(f"    {u.userName} -> {u.permission.name if u.permission else 'None'} (disable={u.disable})")
        self.stdout.write(f"  节点组: {Node_Group.objects.count()}")
        for g in Node_Group.objects.all():
            nodes = list(node_membership_repo.get_nodes_by_group(g).values_list("name", flat=True))
            users = list(g.user_permission.values_list("user_list__userName", flat=True))
            self.stdout.write(f"    {g.name}: nodes={nodes}, users={users}")
        self.stdout.write(f"  节点: {Node.objects.count()}")
        for n in Node.objects.all():
            self.stdout.write(f"    {n.name} -> group={n.group.name if n.group else 'None'}, creator={n.creator.userName if n.creator else 'None'}")
