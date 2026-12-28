"""Tenon 功能测试的公共工具与测试基类。"""
import base64
import hashlib
import uuid
from unittest.mock import patch
from django.test import TestCase, TransactionTestCase, override_settings
from django.core.cache import cache
from rest_framework.test import APIClient
from src.util.jwtUtils import generate_access_token, verify_token


def encrypt_transport_password(plaintext: str) -> str:
    """用面板当前 ML-KEM-1024 公钥把明文密码加密成请求体可用的 pqc1 密文信封。

    密码端点（登录/建用户/改密/设置密码）在非本机开发入口只接受 ML-KEM-1024
    pqc1 信封；测试必须走同一条真实传输契约，而不是依赖 DEBUG 明文兼容。
    """
    from src.apps.core.crypto.password_kem import encrypt_password_envelope

    return encrypt_password_envelope(plaintext)


def _group_key(name: str) -> str:
    """从权限组名称推导稳定的权限组 key。"""
    if "(" in name and name.endswith(")"):
        return name[name.index("(") + 1 : -1]
    return name.lower().replace(" ", "_")


def _test_get_user_id_from_request(request):
    """测试替身：从 Authorization 头的 JWT 令牌中提取用户 ID。"""
    payload = getattr(request, 'jwt_payload', None)
    if payload:
        return payload.user_id
    auth_header = request.META.get('HTTP_AUTHORIZATION', '')
    if auth_header.startswith('Bearer '):
        token = auth_header.split(' ', 1)[1].strip()
        if token:
            try:
                tp = verify_token(token, token_type='access')
                return tp.user_id
            except Exception:
                pass
    return None


def _test_get_user_from_request(request_or_uid):
    """测试替身：从 JWT 令牌或用户 ID 取得 User 对象。"""
    from src.apps.user_manager.models import User
    if isinstance(request_or_uid, int):
        return User.objects.filter(id=request_or_uid).first() or False
    uid = _test_get_user_id_from_request(request_or_uid)
    if uid:
        return User.objects.filter(id=uid).first() or False
    return False


class _BaseTestCaseMixin:
    """事务型与非事务型测试用例共享的基础夹具。"""

    def setUp(self):
        """准备 APIClient、管理员与普通用户令牌，并打好权限查询补丁。"""
        self.client = APIClient()
        self.admin_user = None
        self.admin_token = None
        self.regular_user = None
        self.regular_token = None
        self._setup_test_data()
        self._patch_request_utils()

    def _patch_request_utils(self):
        """把 get_user_by_id 替换为测试实现（api_permission 装饰器依赖它）。"""
        self._patcher_user = patch(
            'src.apps.user_manager.util.userUtils.get_user_by_id',
            side_effect=_test_get_user_from_request
        )
        self._patcher_user.start()
        self.addCleanup(self._patcher_user.stop)

    def _setup_test_data(self):
        """同步权限种子数据，创建管理员与普通用户并签发各自的访问令牌。"""
        from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
        from src.apps.permission_manager.services import PermissionSeedService
        from src.apps.user_manager.models import User
        seed_service = PermissionSeedService()
        seed_service.sync_tables()
        admin_role, _ = PermissionGroup.objects.get_or_create(
            key='super_admin',
            defaults={'name': '超级管理员(super_admin)', 'name_key': 'permission.group.superAdmin', 'disable': False, 'builtin': True},
        )
        regular_role, _ = PermissionGroup.objects.get_or_create(
            key='user',
            defaults={'name': '普通用户(user)', 'name_key': 'permission.group.user', 'disable': False, 'builtin': True},
        )

        self.admin_user, _ = User.objects.update_or_create(
            id=1,
            defaults={
                'userName': 'admin',
                'realName': 'Administrator',
                'email': 'admin@test.com',
                'password': hashlib.md5('Admin@123456'.encode()).hexdigest(),
                'passwordSalt': 'testsalt_admin',
                'disable': False,
                'isNewUser': False,
            }
        )
        UserGroupMembership.objects.get_or_create(user=self.admin_user, group=admin_role)

        self.regular_user, _ = User.objects.update_or_create(
            id=2,
            defaults={
                'userName': 'testuser',
                'realName': 'Test User',
                'email': 'test@test.com',
                'password': hashlib.md5('Test@123456'.encode()).hexdigest(),
                'passwordSalt': 'testsalt_regular',
                'disable': False,
                'isNewUser': False,
            }
        )
        UserGroupMembership.objects.get_or_create(user=self.regular_user, group=regular_role)

        self._sync_user_id_sequence()

        self.admin_token = generate_access_token(self.admin_user.id, self.admin_user.userName)
        self.regular_token = generate_access_token(self.regular_user.id, self.regular_user.userName)

        self._init_screen_cache()

    def _sync_user_id_sequence(self):
        """把 users 表的主键序列推进到现有最大 id 之后。

        PostgreSQL 的 identity sequence 不因显式插入 id 而前进：上面的
        ``update_or_create(id=1/2)`` 之后，首个默认自增的 ``create_user``
        会拿到 id=2 并撞唯一约束。SQLite 的 sqlite_sequence 会自动跟进，
        因此该问题只在 PostgreSQL 上暴露。
        """
        from django.db import connection

        if connection.vendor != "postgresql":
            return
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT setval(pg_get_serial_sequence('users', 'id'), "
                "GREATEST((SELECT MAX(id) FROM users), 1))"
            )

    def _init_screen_cache(self):
        """预置 screenUtil 缓存键，避免统计读取时出现 NoneType 错误。"""
        cache.set('screen:node_count', 0)
        cache.set('screen:user_count', 0)
        cache.set('screen:node_on_line_count', {})
        cache.set('screen:node_alarming_count', [])
        cache.set('screen:node_tasking_count', {})

    def tearDown(self):
        """清空缓存，避免用例间相互污染。"""
        cache.clear()

    def auth_client(self, token=None):
        """给 APIClient 附加 Bearer 凭据，缺省使用管理员令牌。

        Args:
            token: 访问令牌；为空时使用管理员令牌。
        """
        t = token or self.admin_token
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {t}')

    @staticmethod
    def encrypted_password(plaintext: str) -> str:
        """用面板当前公钥加密密码，供测试走真实 RSA-OAEP 传输契约。"""
        return encrypt_transport_password(plaintext)

    def password_payload(self, plaintext: str, *, field: str = "password") -> dict[str, str]:
        """构造密码字段的密文载荷（`password` → `encrypted_password`）。"""
        return {f"encrypted_{field}": encrypt_transport_password(plaintext)}

    def create_user(self, username, email=None, password='Test@123456', permission_group=None, **kwargs):
        """创建测试用户并按需绑定权限组。

        Args:
            username: 用户名。
            email: 邮箱；缺省按用户名推导。
            password: 明文密码，入库前加密。
            permission_group: 权限组（对象、含 key/name 的对象或组标识）。
            **kwargs: realName / disable / isNewUser / role 等覆盖项。

        Returns:
            新建的 User 对象。
        """
        from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
        from src.apps.user_manager.models import User
        from src.util.passwordUtils import encrypt_password

        role = None
        permission_group = kwargs.get('role', permission_group)
        if permission_group is not None:
            if isinstance(permission_group, PermissionGroup):
                role = permission_group
            elif hasattr(permission_group, 'key') and hasattr(permission_group, 'name'):
                role = permission_group
            else:
                role_key = str(permission_group)
                role = PermissionGroup.objects.filter(id=role_key).first()
                if role is None:
                    role = PermissionGroup.objects.filter(key=role_key).first()
                if role is None:
                    role = PermissionGroup.objects.filter(name=role_key).first()
        hashed, salt = encrypt_password(password)
        user = User.objects.create(
            userName=username,
            realName=kwargs.get('realName', username),
            email=email or f'{username}@test.com',
            password=hashed,
            passwordSalt=salt,
            disable=kwargs.get('disable', False),
            isNewUser=kwargs.get('isNewUser', False),
        )
        if role is not None:
            UserGroupMembership.objects.get_or_create(user=user, group=role)
        return user

    def create_role(self, name, permissions=None, **kwargs):
        """创建权限组的别名入口，语义与 create_permission_group 一致。"""
        return self.create_permission_group(name, permissions=permissions, **kwargs)

    def create_permission_group(self, name, permissions=None, **kwargs):
        """创建或重置权限组，并重建其权限节点绑定。

        Args:
            name: 权限组名称，同时用于推导 key。
            permissions: 权限码列表；为空时清空既有绑定。
            **kwargs: creator / disable / builtin 覆盖项。

        Returns:
            保存后的 PermissionGroup 对象。
        """
        from src.apps.permission_manager.models import GroupPermissionNode, PermissionCode, PermissionGroup
        role, _ = PermissionGroup.objects.get_or_create(
            key=_group_key(name),
            defaults={
                'name': name,
                'creator': kwargs.get('creator', self.admin_user),
                'disable': kwargs.get('disable', False),
                'builtin': kwargs.get('builtin', False),
            },
        )
        role.name = name
        role.creator = kwargs.get('creator', self.admin_user)
        role.disable = kwargs.get('disable', False)
        role.save()
        GroupPermissionNode.objects.filter(group=role).delete()
        if permissions:
            for perm in permissions:
                PermissionCode.objects.get_or_create(
                    code=perm,
                    defaults={
                        'module_id': 'test',
                        'category_id': 'test',
                        'label_key': perm,
                        'description_key': perm,
                        'risk_level': 'admin',
                        'active': True,
                    }
                )
                GroupPermissionNode.objects.get_or_create(group=role, node=perm)
        from src.apps.auth.service import invalidate_all
        invalidate_all()
        return role

    def create_node(self, name=None, **kwargs):
        """创建测试节点，缺省生成 UUID 与凭据字段。

        Args:
            name: 节点名称；缺省按 UUID 前缀生成。
            **kwargs: uuid / token_hash / token_salt / description / creator 等覆盖项。

        Returns:
            新建的 Node 对象。
        """
        from src.apps.node_manager.models import Node
        node_uuid = kwargs.get('uuid', str(uuid.uuid4()))
        salt = kwargs.get('token_salt', f'salt_{uuid.uuid4().hex[:8]}')
        node_name = name or f'node-{node_uuid[:8]}'
        return Node.objects.create(
            uuid=node_uuid,
            name=node_name,
            token_hash=kwargs.get('token_hash', f'hash_{uuid.uuid4().hex[:8]}'),
            token_salt=salt,
            description=kwargs.get('description', ''),
            creator=kwargs.get('creator', self.admin_user),
            auth_restrictions_enable=kwargs.get('auth_restrictions_enable', False),
        )

    def create_node_event(self, node, event_type='CPU', level='Warning', description='', **kwargs):
        """为指定节点创建告警事件记录。"""
        from src.apps.node_manager.models import Node_Event
        return Node_Event.objects.create(
            node=node,
            type=event_type,
            description=description,
            level=level,
            **kwargs,
        )

    def create_group(self, name, **kwargs):
        """创建节点组（集群）。"""
        from src.apps.group.manager.models import Node_Group
        return Node_Group.objects.create(
            name=name,
            description=kwargs.get('description', ''),
            leader=kwargs.get('leader', self.admin_user),
        )

    def create_setting(self, key, value, **kwargs):
        """按 key 写入或更新系统设置项。"""
        from src.apps.setting.models import Settings
        obj, _ = Settings.objects.update_or_create(
            key=key,
            defaults={
                'value': value,
                'verify': kwargs.get('verify', False),
                'use_verify': kwargs.get('use_verify', False),
            },
        )
        return obj

    def create_audit(self, action, module, content='', **kwargs):
        """创建审计日志记录。"""
        from src.apps.audit.models import Audit
        return Audit.objects.create(
            user=kwargs.get('user', self.admin_user),
            action=action,
            module=module,
            content=content,
        )

    def create_message(self, title, content, **kwargs):
        """创建通知消息并投递给指定用户。"""
        from src.apps.message.models import Message, UserMessage
        msg = Message.objects.create(title=title, content=content)
        UserMessage.objects.create(
            user=kwargs.get('user', self.admin_user),
            message=msg,
            read=kwargs.get('read', False),
        )
        return msg

    def _get_message_text(self, data):
        """从 API 响应中提取消息文本，兼容 i18n 对象形态。"""
        msg = data.get('message', '')
        if isinstance(msg, dict):
            return msg.get('fallback', '')
        return msg

    def create_plugin(self, name, version='1.0.0', **kwargs):
        """创建插件记录，缺省为禁用状态且保留空清单。"""
        from src.apps.plugin.models import Plugin
        return Plugin.objects.create(
            name=name,
            version=version,
            author=kwargs.get('author', 'test'),
            description=kwargs.get('description', ''),
            manifest=kwargs.get('manifest', {}),
            status=kwargs.get('status', 'disabled'),
            error_message=kwargs.get('error_message', ''),
            permissions=kwargs.get('permissions', []),
            approved_permissions=kwargs.get('approved_permissions', []),
            accepted_agreements=kwargs.get('accepted_agreements', {}),
            install_source=kwargs.get('install_source', {}),
            sandbox_disabled=kwargs.get('sandbox_disabled', False),
            sandbox_confirmed=kwargs.get('sandbox_confirmed', False),
            directory_name=kwargs.get('directory_name', name),
            installed_by=kwargs.get('installed_by', self.admin_user),
        )


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class BaseTestCase(_BaseTestCaseMixin, TestCase):
    """带 APIClient 与 JWT 认证辅助的事务回滚测试基类。"""


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class TransactionBaseTestCase(_BaseTestCaseMixin, TransactionTestCase):
    """提交真实事务的测试基类。

    中间件/consumer 会通过 ``database_sync_to_async`` 在其他线程访问数据库；
    ``TestCase`` 的未提交事务对那个线程不可见，会把存在的用户误判为缺失。
    涉及跨线程/异步 DB 访问的测试应继承本类。
    """
