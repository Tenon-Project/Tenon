"""Tenon 项目 Django 配置。

由 ``django-admin startproject``（Django 4.2.7）生成，并随项目演化持续维护。
"""
import os
import sys
import logging
import dj_database_url
import secrets
from pathlib import Path
from urllib.parse import unquote, urlparse, urlunparse
from src.util.logger import Log, resolve_log_level
from src.util.system_timezone import resolve_system_time_zone
from .logger import InterceptHandler
from Tenon.table_prefix import install_table_prefix_support

# Tenon 包位于仓库根目录（Tenon/settings.py），仓库根取上一级；
# 包从 src/Tenon 迁出后 parents[2] 会越界到仓库之外。
BASE_DIR = Path(__file__).resolve().parents[1]
# 运行时数据目录：config.json、默认 SQLite 库与对象存储降级根目录都收敛在这里。
DATA_DIR = BASE_DIR / 'data'
# 默认 SQLite 数据库文件路径；settings 与安装流程共用这一个来源，避免两处硬编码漂移。
SQLITE_DB_PATH = DATA_DIR / 'db.sqlite3'
DATA_DIR.mkdir(parents=True, exist_ok=True)

INSTALL_LOG_MAX_BYTES = 10 * 1024 * 1024
INSTALL_LOG_BACKUP_COUNT = 3

CONTAINER_IMAGE_BUILD_RESULT_WAIT_SECONDS = os.environ.get(
    "CONTAINER_IMAGE_BUILD_RESULT_WAIT_SECONDS", "3600"
)
CONTAINER_IMAGE_BUILD_RESULT_POLL_SECONDS = os.environ.get(
    "CONTAINER_IMAGE_BUILD_RESULT_POLL_SECONDS", "2"
)
CONTAINER_IMAGE_DOCKER_DAEMON_CHECK_SECONDS = os.environ.get(
    "CONTAINER_IMAGE_DOCKER_DAEMON_CHECK_SECONDS", "30"
)
# 节点侧远程构建是否允许以明文传输仓库密码。默认关闭（走临时凭证或 stdin
# 注入）；仅在受信私网实验环境显式开启。
CONTAINER_IMAGE_ALLOW_PLAINTEXT_NODE_REGISTRY_PASSWORD = os.environ.get(
    "CONTAINER_IMAGE_ALLOW_PLAINTEXT_NODE_REGISTRY_PASSWORD", ""
)
# 公网镜像导入时并发拷贝 blob 的 worker 数。
CONTAINER_IMAGE_IMPORT_COPY_WORKERS = os.environ.get(
    "CONTAINER_IMAGE_IMPORT_COPY_WORKERS", "4"
)
TRIVY_BINARY = os.getenv("TRIVY_BINARY", "trivy")
TRIVY_SCAN_TIMEOUT = os.getenv("TRIVY_SCAN_TIMEOUT", "300")


def _get_config():
    """读取安装配置文件 ``data/config.json`` 并解密其中的敏感字段。

    业务密钥（数据库/Redis/S3 存储/TDengine/Registry 密码与连接串、插件
    bundle 私钥）以 Fernet 密文保存。此处必须完成解密，否则后续
    ``urlparse(database.url)`` 等调用会拿到密文字典而失败。优先使用
    ``security.config_encryption_key``，早期部署回落到 ``SECRET_KEY`` 派生。

    Returns:
        解析并解密后的配置字典；文件缺失或无法读取时返回空字典。
    """
    config_file = BASE_DIR / 'data' / 'config.json'
    if config_file.exists():
        try:
            import json
            with open(config_file, 'r') as f:
                payload = json.load(f)
            return _decrypt_config_payload(payload)
        except Exception:
            pass
    return {}


# 需要解密的字段，与 apps/install/api/config_manager.SENSITIVE_CONFIG_FIELDS 对齐。
_SENSITIVE_CONFIG_FIELDS = {
    'database': ('password', 'url'),
    'redis': ('password', 'url'),
    's3': ('secret_key',),
    'minio': ('secret_key',),  # 旧段名兼容解密
    'tdengine': ('password',),
    'container_registry': ('password',),
    'security': ('bundle_signing_private_key',),
}
_ENCRYPTED_VALUE_MARKER = '__tenon_install_encrypted__'
_LEGACY_ENCRYPTED_VALUE_MARKERS = ('__tenon_install_encrypted__', '__server_manager_install_encrypted__')


def _decrypt_config_payload(payload):
    """就地解密安装配置载荷中的敏感字段。

    Args:
        payload: 从 ``data/config.json`` 加载的原始字典。

    Returns:
        解密已识别密文字段后的载荷字典；``payload`` 非字典时返回 ``{}``。
    """
    if not isinstance(payload, dict):
        return {}
    cipher_ctx = _config_cipher(payload)
    if cipher_ctx is None:
        return payload
    cipher, legacy_fernet_key = cipher_ctx
    for section, fields in _SENSITIVE_CONFIG_FIELDS.items():
        section_payload = payload.get(section)
        if not isinstance(section_payload, dict):
            continue
        for field in fields:
            value = section_payload.get(field)
            if not isinstance(value, dict) or not any(
                value.get(marker) is not None for marker in _LEGACY_ENCRYPTED_VALUE_MARKERS
            ):
                continue
            try:
                section_payload[field] = cipher.decrypt(
                    str(value.get('value') or ''),
                    legacy_fernet_key=legacy_fernet_key,
                ).decode('utf-8')
            except Exception:
                section_payload[field] = ''
    return payload


def _config_cipher(payload):
    """按自举根密钥构造配置解密器；密钥缺失时回落到 ``SECRET_KEY`` 派生。

    Args:
        payload: 原始安装配置字典。

    Returns:
        二元组 ``(SymmetricCipher, legacy_fernet_key)``；无可用密钥时返回 ``None``。
    """
    from base64 import urlsafe_b64decode, urlsafe_b64encode
    from hashlib import sha256
    from src.apps.core.crypto.symmetric import SymmetricCipher

    security = payload.get('security') if isinstance(payload, dict) else None
    encoded = security.get('config_encryption_key') if isinstance(security, dict) else None
    if isinstance(encoded, str) and encoded.strip():
        try:
            decoded = urlsafe_b64decode(encoded.strip().encode('ascii'))
            if len(decoded) == 32:
                return (
                    SymmetricCipher(decoded, domain='install_config'),
                    urlsafe_b64encode(decoded),
                )
        except (ValueError, TypeError):
            pass
    # 早期部署没有根密钥：回落到当时用来加密的 SECRET_KEY。
    raw_secret = (
        os.getenv('DJANGO_SECRET_KEY')
        or os.getenv('SECRET_KEY')
        or (security or {}).get('django_secret_key')
        or (security or {}).get('secret_key')
    )
    if not isinstance(raw_secret, str) or not raw_secret:
        return None
    secret_bytes = raw_secret.encode('utf-8')
    return (
        SymmetricCipher(secret_bytes, domain='install_config'),
        urlsafe_b64encode(sha256(secret_bytes).digest()),
    )


_install_config = _get_config()


# 部署模板里的占位值。它们长度足以通过常规校验，因此必须在启动阶段显式拒绝，
# 否则运维忘记替换就会得到一个公开已知的 JWT 签名密钥。
PLACEHOLDER_SECRET_MARKERS = ('change-me-',)


def _config_secret_value(raw_value: object) -> str:
    """从 ``config.json`` 的 ``security`` 节取出明文密钥字符串。

    历史版本曾把自举密钥（``django_secret_key`` / ``jwt_secret``）加密写入，
    而解密又依赖 ``SECRET_KEY`` 本身，形成无法自解的循环。对加密态字典返回
    空串，交由调用方走环境变量或自动生成路径，避免启动崩溃。

    Args:
        raw_value: 从 ``config.json['security']`` 读取的原始值。

    Returns:
        明文密钥字符串；若 ``raw_value`` 非字符串则返回 ``""``。
    """
    if isinstance(raw_value, str):
        return raw_value
    return ''


def _reject_placeholder_secret(field_name: str, value: str) -> str:
    """拒绝部署模板遗留的占位密钥。

    Args:
        field_name: 正在校验的配置项或环境变量名。
        value: 配置的密钥字符串。

    Returns:
        校验通过的原始密钥值。

    Raises:
        RuntimeError: 当 ``value`` 以任一占位标记开头时抛出。
    """
    lowered = value.strip().lower()
    for marker in PLACEHOLDER_SECRET_MARKERS:
        if lowered.startswith(marker):
            raise RuntimeError(
                f'{field_name} 仍是部署模板占位值，请替换为随机密钥'
                '（python3 -c "import secrets; print(secrets.token_urlsafe(48))"）'
            )
    return value


def _resolve_secret_key() -> str:
    """从环境变量或安装配置解析 Django ``SECRET_KEY``，开发环境下自动生成。

    Returns:
        当前生效的 Django 密钥字符串。

    Raises:
        RuntimeError: 已安装生产环境缺失密钥或密钥仍为占位值时抛出。
    """
    security_config = _install_config.get('security') or {}
    configured = (
        os.getenv('DJANGO_SECRET_KEY')
        or os.getenv('SECRET_KEY')
        or _config_secret_value(security_config.get('django_secret_key'))
        or _config_secret_value(security_config.get('secret_key'))
    )
    if configured:
        return _reject_placeholder_secret('DJANGO_SECRET_KEY', configured)
    if _install_config.get('installed') and os.getenv('DEBUG', 'True') != 'True':
        raise RuntimeError('DJANGO_SECRET_KEY 未配置，已安装生产环境拒绝使用默认密钥')
    # 开发环境：自动生成密钥并写回 config.json，确保重启后 JWT 不失效
    generated = 'django-insecure-dev-' + secrets.token_urlsafe(48)
    _persist_generated_secret('django_secret_key', generated)
    return generated


def _resolve_jwt_secret_key() -> str:
    """从环境变量或安装配置解析专用 JWT 签名密钥，开发环境下自动生成。

    Returns:
        当前生效的 JWT 签名密钥字符串。

    Raises:
        RuntimeError: 已安装生产环境缺失密钥或密钥仍为占位值时抛出。
    """
    security_config = _install_config.get('security') or {}
    configured = (
        os.getenv('JWT_SECRET_KEY')
        or _config_secret_value(security_config.get('jwt_secret'))
    )
    if configured:
        return _reject_placeholder_secret('JWT_SECRET_KEY', configured)
    if _install_config.get('installed') and os.getenv('DEBUG', 'True') != 'True':
        raise RuntimeError('JWT_SECRET_KEY 未配置，已安装生产环境拒绝使用默认密钥')
    # 开发环境：自动生成专用 JWT 密钥并写回 config.json
    generated = 'jwt-insecure-dev-' + secrets.token_urlsafe(48)
    _persist_generated_secret('jwt_secret', generated)
    return generated


def _persist_generated_secret(field_name: str, value: str) -> None:
    """将自动生成的密钥持久化到 ``data/config.json``，确保重启后不变。

    Args:
        field_name: ``data/config.json`` 中 ``security`` 节下的键名。
        value: 待保存的生成密钥字符串。
    """
    config_file = BASE_DIR / 'data' / 'config.json'
    try:
        config_file.parent.mkdir(parents=True, exist_ok=True)
        import json
        existing: dict = {}
        if config_file.exists():
            with open(config_file, 'r') as f:
                existing = json.load(f)
        security = existing.get('security') or {}
        security[field_name] = value
        existing['security'] = security
        with open(config_file, 'w', encoding='utf-8') as f:
            json.dump(existing, f, indent=2, ensure_ascii=False)
        # 更新内存中的 _install_config，使后续读取保持一致。
        _install_config['security'] = security
        Log.info(f'已自动生成并持久化 {field_name} 到 config.json')
    except Exception as e:
        Log.warning(f'持久化 {field_name} 到 config.json 失败: {e}，重启后 JWT 可能失效')


SECRET_KEY = _resolve_secret_key()

# JWT 专用签名密钥，独立于 Django SECRET_KEY，确保修改 Django 密钥不影响已签发的 JWT。
JWT_SECRET_KEY = _resolve_jwt_secret_key()

DEBUG = os.getenv('DEBUG', 'True') == 'True'

# ALLOWED_HOSTS 从环境变量读取；仅 DEBUG 模式默认放开为 ["*"]。
_allowed_hosts_env = os.getenv('ALLOWED_HOSTS', '')
if _allowed_hosts_env:
    ALLOWED_HOSTS = [h.strip() for h in _allowed_hosts_env.split(',') if h.strip()]
elif DEBUG:
    ALLOWED_HOSTS = ["*"]
else:
    ALLOWED_HOSTS = []

# CSRF 中间件因采用 JWT 认证而有意禁用；
# 保留 CSRF_TRUSTED_ORIGINS 供未来可能的 Cookie 端点使用。
_csrf_origins_env = os.getenv('CSRF_TRUSTED_ORIGINS', '')
if _csrf_origins_env:
    CSRF_TRUSTED_ORIGINS = [o.strip() for o in _csrf_origins_env.split(',') if o.strip()]

INSTALLED_APPS = [
    'daphne',  # WebSocket 服务
    'channels',  # Channels 异步层
    'django_eventstream',  # SSE 事件流
    'rest_framework',  # DRF 接口框架
    'drf_spectacular',  # OpenAPI/Swagger 文档
    'django.contrib.auth',  # Django 认证模型
    'django.contrib.contenttypes',  # Django 内容类型
    'src.apps.core',  # 核心契约 / 注册表 / 鉴权接缝
    'src.apps.core.runtime_control',  # 通用 Runtime Host/Pool/Placement/Lease 控制面
    'src.apps.core.host_process',  # 宿主侧托管子进程与运行时包管理
    'src.apps.core.guard',  # 统一审批与操作确认内核
    'src.apps.core.business_logs',  # 通用业务日志多后端存储内核
    'src.apps.core.llm',  # LLM 连接器注册表
    'src.apps.agent',  # AI Agent 运行时（会话/运行/审批/审计/用量）
    'src.apps.core.captcha',  # 验证码服务商注册表
    'src.apps.core.two_factor',  # 二次验证服务商注册表
    'src.apps.core.oauth2',  # OAuth2 服务商注册表
    'src.apps.core.api_key',  # 外部 API 凭据（MCP/CLI 认证 + 高危工具授权）
    'src.apps.mcp',  # MCP 服务端（外部 Agent 经 MCP 协议调用宿主工具）
    'src.apps.workers',  # Worker 队列注册表
    'src.apps.scheduler',  # 调度器注册表
    'src.apps.performance',  # 性能预算与背压
    'src.apps.command_tool',  # 管理 CLI 命令工具
    'src.apps.setting',  # 配置与设置
    'src.apps.auth',  # 认证
    'src.apps.user_manager',  # 用户管理
    'src.apps.permission_manager',  # 权限管理
    'src.apps.node_manager',  # 节点管理
    "src.apps.group.manager",  # 集群/组管理
    'src.apps.dashboard',  # 仪表盘
    'src.apps.audit',  # 审计日志
    'src.apps.message',  # 消息与通知
    "src.apps.group.group_task",  # 定时集群任务
    "src.apps.group.commandExecution",  # 集群命令执行
    "src.apps.group.playbook",  # 命令模板与 Playbook
    "src.apps.group.file_send",  # 集群文件分发
    "src.apps.group.drift",  # 配置漂移检测
    "src.apps.container_image",  # 容器镜像管理
    "src.apps.package_proxy",  # pip 中央代理（源组、镜像、缓存策略）
    "src.apps.os_package_proxy",  # APT/YUM 仓库独立权限域
    "src.apps.screen",  # 数据大屏 SSE
    'src.apps.plugin',  # 插件系统
    'src.apps.tdengine',  # 时序数据库适配器
    'src.apps.s3_storage',  # S3 降级存储（本地文件系统 + 票据代理）
    'src.apps.install',  # 首次安装流程
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    # 插件静态资源带 ETag/Last-Modified；由该中间件处理 If-None-Match/If-Modified-Since
    # 的 304 校验，避免浏览器在 no-cache 下每次全量拉取。
    'django.middleware.http.ConditionalGetMiddleware',
    'django.middleware.common.CommonMiddleware',
    'src.apps.performance.enforcer.HttpTimingMiddleware',
    'src.middleware.TrustedIngressMiddleware.TrustedIngressMiddleware',
    'src.middleware.RequestContextMiddleware.RequestContextMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'src.middleware.AuthMiddleware.AuthMiddleware',
    'src.middleware.APICallCounterMiddleware.APICallCounterMiddleware',
]

ROOT_URLCONF = 'Tenon.urls'
APPEND_SLASH = False

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
            ],
        },
    },
]

WSGI_APPLICATION = 'Tenon.wsgi.application'
ASGI_APPLICATION = 'Tenon.asgi.application'

# 数据库配置
_db_config = _install_config.get('database', {})
_redis_config = _install_config.get('redis', {})
# 安装配置段：新名 `s3` 为权威；历史 config.json 中的 `minio` 段兼容读取并告警。
_s3_config = _install_config.get('s3') or _install_config.get('minio') or {}
if not _install_config.get('s3') and _install_config.get('minio'):
    Log.warning("检测到安装配置使用旧段名 `minio`，请迁移为 `s3`（旧段名仍兼容读取）")
_tdengine_config = _install_config.get('tdengine', {})
# Schema-first opt-in; production PostgreSQL delivery can be enabled after migration.
TENON_AUDIT_DURABLE_DELIVERY = os.getenv("TENON_AUDIT_DURABLE_DELIVERY", "").strip().lower() in {"1", "true", "yes", "on"}

DB_TABLE_PREFIX = _db_config.get('prefix') or os.getenv('DB_TABLE_PREFIX', '')
install_table_prefix_support(DB_TABLE_PREFIX)


def _as_bool(value, default=False):
    """将配置值转换为布尔值。

    Args:
        value: 原始布尔值、字符串或 ``None`` 配置项。
        default: ``value`` 为 ``None`` 时返回的默认值。

    Returns:
        转换后的布尔结果。
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).lower() == 'true'


def _apply_db_connect_timeout(databases, *defaults):
    """为非 SQLite 数据库补充驱动级 TCP 连接超时（秒）。

    psycopg2 与 pymysql 均识别 ``connect_timeout``。缺失时，慢/挂死网络下的
    socket 连接可能等待 TCP 重传而超过 preflight 看门狗，破坏快速失败语义。
    SQLite 无网络阶段直接跳过，并保留调用方显式设置的超时。

    Args:
        databases: 待就地更新的 Django ``DATABASES`` 配置字典。
        *defaults: 位置默认超时参数；提供时使用 ``defaults[0]``。
    """
    if not defaults:
        return
    db = databases['default']
    if db.get('ENGINE') == 'django.db.backends.sqlite3':
        return
    options = db.setdefault('OPTIONS', {})
    options.setdefault('connect_timeout', defaults[0])

# 数据库选择优先级：显式环境 URL > 配置文件 URL > 强制 SQLite > 默认值。
# DATABASE_URL 是容器化部署的持久化数据库契约，不能因 DEBUG=True 被忽略。
_oceanbase_url_env = os.getenv('OCEANBASE_URL')
_db_url = _oceanbase_url_env or os.getenv('DATABASE_URL') or _db_config.get('url')
_force_sqlite = _as_bool(os.getenv('TENON_FORCE_SQLITE'), False)
if _force_sqlite:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': SQLITE_DB_PATH,
        }
    }
else:
    if _db_url:
        _db_scheme = urlparse(_db_url).scheme.lower()
        _oceanbase_url = bool(_oceanbase_url_env) or _db_scheme in {'oceanbase', 'oceanbase+mysql', 'mysql+oceanbase'}
        _database_url = f"mysql{_db_url[len(_db_scheme):]}" if _oceanbase_url else _db_url
        _parsed_db = dj_database_url.parse(_database_url)
        if _oceanbase_url:
            _parsed_db['ENGINE'] = 'Tenon.db_backends.oceanbase'
        elif _db_scheme in {'postgres', 'postgresql'}:
            # dj-config-url 0.1.x 会把 postgres URL 映射到已移除的旧后端
            # django.db.backends.postgresql_psycopg2；统一规范化为现代引擎名，
            # 避免使用 DATABASE_URL 的 Django 5.2 部署在首次连接时报错。
            _parsed_db['ENGINE'] = 'django.db.backends.postgresql'
        DATABASES = {
            'default': _parsed_db
        }
    elif DEBUG and _db_config.get('type', 'sqlite') == 'sqlite':
        DATABASES = {
            'default': {
                'ENGINE': 'django.db.backends.sqlite3',
                'NAME': SQLITE_DB_PATH,
            }
        }
    elif _db_config.get('type') in {'mysql', 'oceanbase'}:
        _db_type = _db_config.get('type')
        DATABASES = {
            'default': {
                'ENGINE': (
                    'Tenon.db_backends.oceanbase'
                    if _db_type == 'oceanbase'
                    else 'django.db.backends.mysql'
                ),
                'NAME': _db_config.get('name', 'tenon'),
                'USER': _db_config.get('user', 'root'),
                'PASSWORD': _db_config.get('password', ''),
                'HOST': _db_config.get('host', 'localhost'),
                'PORT': str(_db_config.get('port', 2881 if _db_type == 'oceanbase' else 3306)),
                'OPTIONS': {
                    'charset': 'utf8mb4',
                },
            }
        }
    elif _db_config.get('type') == 'postgresql':
        DATABASES = {
            'default': {
                'ENGINE': 'django.db.backends.postgresql',
                'NAME': _db_config.get('name', 'tenon'),
                'USER': _db_config.get('user', 'postgres'),
                'PASSWORD': _db_config.get('password', ''),
                'HOST': _db_config.get('host', 'localhost'),
                'PORT': str(_db_config.get('port', 5432)),
            }
        }
    else:
        DATABASES = {
            'default': {
                'ENGINE': 'django.db.backends.sqlite3',
                'NAME': SQLITE_DB_PATH,
            }
        }

if DATABASES['default']['ENGINE'] == 'django.db.backends.sqlite3':
    SILENCED_SYSTEM_CHECKS = ['models.W046']
    # 事务以 BEGIN IMMEDIATE 开启（Django 5.1+）：写事务先行持锁，
    # 避免 WAL 下“先读建快照、后写升级锁”触发 SQLITE_BUSY_SNAPSHOT
    # （该错误不受 busy_timeout 控制会立即失败）。
    _sqlite_options = DATABASES['default'].setdefault('OPTIONS', {})
    _sqlite_options.setdefault('transaction_mode', 'IMMEDIATE')
    # 注册 SQLite 开发环境连接初始化（WAL + busy_timeout），缓解多进程写锁冲突。
    from Tenon.sqlite_pragmas import _init_sqlite_pragmas  # noqa: E402,F401
else:
    # 驱动级 TCP 连接超时，与 preflight 看门狗形成双保险防止挂死。
    _apply_db_connect_timeout(DATABASES, 5)
    from Tenon.postgres_pool import configure_asgi_postgres_pool

    configure_asgi_postgres_pool(DATABASES["default"])

AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]

LANGUAGE_CODE = 'zh-hans'
# 服务端默认时区：读取部署主机的 IANA 时区（可用 TENON_TIME_ZONE 显式覆盖），
# 用于解析旧的无偏移输入和调度任务，不覆盖前端浏览器的展示时区。
TIME_ZONE = resolve_system_time_zone()
USE_I18N = True
USE_TZ = True

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Redis 优先级：环境变量 > 配置文件 > 默认值，确保编排可覆盖安装期配置。
_redis_url = os.getenv('REDIS_URL') or _redis_config.get('url') or 'redis://localhost:6379'


def _test_isolated_redis_url(redis_url: str, test_db: int = 15) -> str:
    """将 Redis URL 中的数据库索引替换为测试隔离库。

    权限缓存键仅含代次与 user_id，没有实例前缀，测试主键会与共享 Redis 中
    的本机真实 Panel 撞车。切换至独立 DB 同时保留真实 Redis 组件行为。

    Args:
        redis_url: 原始 Redis 连接 URL。
        test_db: 为测试预留的逻辑 Redis 数据库编号。

    Returns:
        切换到 ``test_db`` 的 Redis URL；无 scheme 时原样返回。
    """
    parsed = urlparse(str(redis_url or ''))
    if not parsed.scheme:
        return redis_url
    return urlunparse(parsed._replace(path=f'/{test_db}'))


# pytest 与 ``manage.py test`` 统一使用隔离 Redis 数据库；
# 仅检查 manage.py 的 sys.argv[1]，避免类似 ``install --xxx test`` 的参数误触发。
if "pytest" in sys.argv[0] or (len(sys.argv) > 1 and sys.argv[1] == "test"):
    _redis_url = _test_isolated_redis_url(_redis_url)


def _eventstream_redis_options(
    redis_url: str,
) -> dict[str, str | int | bool]:
    """将共享 Redis URL 转换为 ``django-eventstream`` 连接参数字典。

    Args:
        redis_url: Redis 连接 URL 字符串。

    Returns:
        包含 host、port、db 及可选认证/SSL 配置的参数字典。
    """
    parsed = urlparse(str(redis_url or ''))
    database_path = parsed.path.lstrip('/')
    try:
        database = int(database_path or 0)
    except ValueError:
        database = 0
    options: dict[str, str | int | bool] = {
        'host': parsed.hostname or 'localhost',
        'port': int(parsed.port or 6379),
        'db': database,
    }
    if parsed.username:
        options['username'] = unquote(parsed.username)
    if parsed.password:
        options['password'] = unquote(parsed.password)
    if parsed.scheme == 'rediss':
        options['ssl'] = True
    return options


EVENTSTREAM_REDIS = _eventstream_redis_options(_redis_url)
EVENTSTREAM_CHANNELMANAGER_CLASS = (
    'Tenon.eventstream_channel_manager.TenonChannelManager'
)

CHANNEL_LAYERS = {
    'default': {
        'BACKEND': 'Tenon.redis_channel_layer.RetryingRedisChannelLayer',
        'CONFIG': {
            'hosts': [{
                'address': _redis_url,
                'socket_timeout': 30,
                'socket_connect_timeout': 10,
                'health_check_interval': 30,
                'retry_on_timeout': True,
            }],
        },
    },
}

CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": _redis_url,
        "OPTIONS": {
            "socket_timeout": float(os.getenv("TENON_CACHE_SOCKET_TIMEOUT", "15")),
            "socket_connect_timeout": min(10, float(os.getenv("TENON_CACHE_SOCKET_TIMEOUT", "10"))),
            "health_check_interval": 30,
            "retry_on_timeout": "TENON_CACHE_SOCKET_TIMEOUT" not in os.environ,
        },
    }
}

# S3 对象存储配置。环境变量新名 S3_* 为权威；旧名 RUSTFS_*/MINIO_*
# 仍兼容读取并按变量一次性告警，保障存量部署平滑升级。
_legacy_s3_env_warned: set[str] = set()


def _s3_env(new_name: str, legacy_names: tuple[str, ...] = ()) -> str | None:
    """读取 S3 配置环境变量；新名优先，旧名兜底并一次性发出弃用告警。

    Args:
        new_name: 规范的新环境变量名。
        legacy_names: 按顺序检查的已弃用旧环境变量名。

    Returns:
        找到的环境变量值，未设置时返回 ``None``。
    """
    value = os.getenv(new_name)
    if value is not None:
        return value
    for legacy in legacy_names:
        legacy_value = os.getenv(legacy)
        if legacy_value is not None:
            if legacy not in _legacy_s3_env_warned:
                _legacy_s3_env_warned.add(legacy)
                Log.warning(f"环境变量 {legacy} 已弃用，请改用 {new_name}（旧名仍兼容读取，下版本移除）")
            return legacy_value
    return None


S3 = {
    # 端点留空即进入本地文件系统模式，不做 S3 回迁。
    # 生产部署通过 docker-compose 显式设置 S3_ENDPOINT；旧配置 endpoint 字段同样生效。
    'ENDPOINT': _s3_env('S3_ENDPOINT', ('RUSTFS_ENDPOINT', 'MINIO_ENDPOINT')) or _s3_config.get('endpoint') or '',
    'PUBLIC_ENDPOINT': (
        _s3_env('S3_PUBLIC_ENDPOINT', ('RUSTFS_PUBLIC_ENDPOINT', 'MINIO_PUBLIC_ENDPOINT'))
        or _s3_env('S3_ENDPOINT', ('RUSTFS_ENDPOINT', 'MINIO_ENDPOINT'))
        or _s3_config.get('public_endpoint') or _s3_config.get('endpoint') or ''
    ),
    'ACCESS_KEY': _s3_env('S3_ACCESS_KEY', ('RUSTFS_ACCESS_KEY', 'MINIO_ACCESS_KEY')) or _s3_config.get('access_key') or 'rustfsadmin',
    'SECRET_KEY': _s3_env('S3_SECRET_KEY', ('RUSTFS_SECRET_KEY', 'MINIO_SECRET_KEY')) or _s3_config.get('secret_key') or 'rustfsadmin',
    'BUCKET': _s3_env('S3_BUCKET', ('RUSTFS_BUCKET', 'MINIO_BUCKET')) or _s3_config.get('bucket') or 'file-distribution',
    'SECURE': _as_bool(_s3_env('S3_SECURE', ('RUSTFS_SECURE', 'MINIO_SECURE')), _as_bool(_s3_config.get('secure'))),
    # 本地降级文件根目录：S3 未配置或降级期间的落盘位置（见 apps/s3_storage）。
    'LOCAL_ROOT': os.getenv('S3_LOCAL_ROOT') or _s3_config.get('local_root') or 'data/objectstore',
    # Panel 对外基址：本地票据代理 URL 的 host 来源，缺省回退请求 Host 或 ALLOWED_HOSTS 首项。
    'PUBLIC_BASE': os.getenv('S3_PUBLIC_BASE') or _s3_config.get('public_base') or '',
    # 内部 S3 通道可用容器 HTTP，但发往浏览器/节点的预签名 URL 在生产默认启用 HTTPS，
    # 避免遗漏 PUBLIC_SECURE 时回退为内部明文协议。
    'PUBLIC_SECURE': _as_bool(
        _s3_config.get('public_secure'),
        _as_bool(
            _s3_env('S3_PUBLIC_SECURE', ('RUSTFS_PUBLIC_SECURE', 'MINIO_PUBLIC_SECURE')),
            not DEBUG,
        ),
    ),
    # s3.retention_cleanup 清理终态降级登记行的保留天数；failed 保留更久便于排障。
    'FALLBACK_RETENTION_DAYS': {
        'migrated': int(_s3_config.get('fallback_retention_migrated_days') or 7),
        'failed': int(_s3_config.get('fallback_retention_failed_days') or 30),
    },
}

CONTAINER_REGISTRY = {
    'HOST': os.getenv('CONTAINER_REGISTRY_HOST', 'localhost:5000'),
    'SCHEME': os.getenv('CONTAINER_REGISTRY_SCHEME', 'http'),
    'SERVICE_URL': os.getenv('CONTAINER_REGISTRY_SERVICE_URL', 'http://registry:5000'),
    'STORAGE_PREFIX': os.getenv('CONTAINER_REGISTRY_STORAGE_PREFIX', ''),
    'USERNAME': os.getenv('CONTAINER_REGISTRY_USERNAME', ''),
    'PASSWORD': os.getenv('CONTAINER_REGISTRY_PASSWORD', ''),
}

TDENGINE = {
    # URL 留空即进入主库降级常驻模式，不做 TDengine 回迁；
    # 生产部署经 docker-compose 显式设置 TDENGINE_URL。
    'URL': os.getenv('TDENGINE_URL') or _tdengine_config.get('url') or '',
    'USER': os.getenv('TDENGINE_USER') or _tdengine_config.get('user') or 'root',
    'PASSWORD': (os.getenv('TDENGINE_PASSWORD') if 'TDENGINE_PASSWORD' in os.environ else _tdengine_config.get('password', 'taosdata')),
    'DATABASE': os.getenv('TDENGINE_DB') or _tdengine_config.get('database') or 'tenon',
    'KEEP_DAYS': int(os.getenv('TDENGINE_KEEP_DAYS') or _tdengine_config.get('keep_days') or '180'),
}

# /healthz 参与就绪判定的依赖集合。database、cache 恒为必需；
# 默认不含 tdengine，避免未配置或降级状态下触发健康容器重启。
HEALTH_KNOWN_CHECKS = ('database', 'cache', 'tdengine')

HEALTH_REQUIRED_CHECKS = tuple(
    item.strip()
    for item in os.getenv(
        'TENON_HEALTH_REQUIRED_CHECKS',
        'database,cache',
    ).split(',')
    if item.strip()
)

# 显式拒绝未知检查名，避免拼写错误把必需项静默变成可选项。
_unknown_health_checks = sorted(set(HEALTH_REQUIRED_CHECKS) - set(HEALTH_KNOWN_CHECKS))
if _unknown_health_checks:
    raise RuntimeError(
        'TENON_HEALTH_REQUIRED_CHECKS 含未知依赖: '
        + ', '.join(_unknown_health_checks)
        + f'（可选值: {", ".join(HEALTH_KNOWN_CHECKS)}）'
    )

# 数据集 SFTP 上传：SFTPGo 连接参数与生命周期模式。
# 默认由 Panel 托管子进程（embedded）；external 复用外部实例，disabled 关闭能力。
# 路径配置仅走宿主机环境变量，不经 config.json 以免重写配置时丢失。
SFTPGO = {
    'ENABLED': _as_bool(os.getenv('SFTPGO_ENABLED'), True),
    'MODE': (os.getenv('SFTPGO_MODE') or 'embedded').strip().lower(),
    'BINARY': os.getenv('SFTPGO_BINARY', ''),
    'SFTP_PORT': int(os.getenv('SFTPGO_SFTP_PORT') or '2022'),
    'BIND_ADDRESS': os.getenv('SFTPGO_BIND_ADDRESS', '0.0.0.0'),
    'PUBLIC_HOST': os.getenv('SFTPGO_PUBLIC_HOST', ''),
    'PUBLIC_PORT': int(os.getenv('SFTPGO_PUBLIC_PORT') or os.getenv('SFTPGO_SFTP_PORT') or '2022'),
    'PANEL_INTERNAL_URL': (
        os.getenv('SFTPGO_PANEL_INTERNAL_URL') or 'http://127.0.0.1:8000'
    ).rstrip('/'),
    'HOOK_SECRET': os.getenv('SFTPGO_HOOK_SECRET', ''),
    'HOOK_SECRET_FILE': os.getenv('SFTPGO_HOOK_SECRET_FILE', ''),
    'DATA_DIR': os.getenv('SFTPGO_DATA_DIR') or str(DATA_DIR / 'sftpgo'),
    # S3 后端的本地缓冲目录（非虚拟根）；必须对 SFTPGo 进程可写。
    'HOME_DIR': os.getenv('SFTPGO_HOME_DIR') or '/tmp',
    'S3_ENDPOINT': os.getenv('SFTPGO_S3_ENDPOINT', ''),
    'S3_REGION': os.getenv('SFTPGO_S3_REGION', 'us-east-1'),
    'S3_FORCE_PATH_STYLE': _as_bool(os.getenv('SFTPGO_S3_FORCE_PATH_STYLE'), True),
    'S3_SKIP_TLS_VERIFY': _as_bool(os.getenv('SFTPGO_S3_SKIP_TLS_VERIFY'), False),
    'CREDENTIAL_TTL_SECONDS': int(os.getenv('SFTPGO_CREDENTIAL_TTL_SECONDS') or '1800'),
    'MAX_FILES': int(os.getenv('SFTPGO_MAX_FILES') or '50000'),
    'AUTO_DOWNLOAD': _as_bool(os.getenv('SFTPGO_AUTO_DOWNLOAD'), True),
    'TRUSTED_CIDRS': os.getenv('SFTPGO_TRUSTED_CIDRS', '127.0.0.0/8,::1/128'),
    'VERSION': os.getenv('SFTPGO_VERSION', '2.7.6'),
}

# 独立 Git Smart HTTP 数据面（uvicorn）。Daphne 会在进入应用前缓冲整个请求体，
# 因此 Git pack 流量经 nginx /git/ 绕开 Panel ASGI。
GIT_GATEWAY = {
    'HOST': os.getenv('GIT_GATEWAY_HOST', '127.0.0.1'),
    'PORT': int(os.getenv('GIT_GATEWAY_PORT') or '8011'),
    'PART_SIZE_BYTES': int(os.getenv('GIT_GATEWAY_PART_SIZE_BYTES') or str(16 * 1024 * 1024)),
    'MAX_BUNDLE_BYTES': int(os.getenv('GIT_GATEWAY_MAX_BUNDLE_BYTES') or str(1024 * 1024 * 1024)),
    'MAX_CONCURRENT_PUSHES': int(os.getenv('GIT_GATEWAY_MAX_CONCURRENT_PUSHES') or '4'),
}

if SFTPGO['MODE'] not in {'embedded', 'external', 'disabled'}:
    raise RuntimeError(
        f"SFTPGO_MODE 只能是 embedded/external/disabled，当前值: {SFTPGO['MODE']!r}"
    )
if not 60 <= SFTPGO['CREDENTIAL_TTL_SECONDS'] <= 86400:
    raise RuntimeError('SFTPGO_CREDENTIAL_TTL_SECONDS 必须在 60..86400 之间')

# 启动前环境检查（preflight）阻断判定集合。database、redis 恒为必需；
# tdengine/s3/sftpgo 默认仅告警，显式加入此处时失败即拒启。
# 设置 SKIP_ENVIRONMENT_CHECK 可整体跳过检查（见 apps/core/preflight.py）。
PREFLIGHT_KNOWN_CHECKS = ('database', 'redis', 'tdengine', 's3', 'sftpgo')

_preflight_required_raw = tuple(
    item.strip()
    for item in os.getenv(
        'TENON_PREFLIGHT_REQUIRED_CHECKS',
        'database,redis',
    ).split(',')
    if item.strip()
)

# 旧检查名 `minio` 兼容映射为 `s3` 并一次性告警。
_preflight_required_legacy = [item for item in _preflight_required_raw if item == 'minio']
if _preflight_required_legacy and 'minio' not in _legacy_s3_env_warned:
    _legacy_s3_env_warned.add('minio')
    Log.warning("TENON_PREFLIGHT_REQUIRED_CHECKS 中的 `minio` 已更名为 `s3`（旧名仍兼容，下版本移除）")
PREFLIGHT_REQUIRED_CHECKS = tuple(
    's3' if item == 'minio' else item for item in _preflight_required_raw
)

# 显式拒绝未知检查名，防止拼写错误静默失效。
_unknown_preflight_checks = sorted(set(PREFLIGHT_REQUIRED_CHECKS) - set(PREFLIGHT_KNOWN_CHECKS))
if _unknown_preflight_checks:
    raise RuntimeError(
        'TENON_PREFLIGHT_REQUIRED_CHECKS 含未知依赖: '
        + ', '.join(_unknown_preflight_checks)
        + f'（可选值: {", ".join(PREFLIGHT_KNOWN_CHECKS)}）'
    )

REMOTE_DESKTOP = {
    'GATEWAY_URL': os.getenv('REMOTE_DESKTOP_GATEWAY_URL', ''),
    'RELAY_URL': os.getenv('REMOTE_DESKTOP_RELAY_URL', os.getenv('REMOTE_DESKTOP_GATEWAY_URL', '')),
    'CLIENT_GATEWAY_URL': os.getenv('REMOTE_DESKTOP_CLIENT_GATEWAY_URL', ''),
    'CLIENT_CONNECT_URL': os.getenv('REMOTE_DESKTOP_CLIENT_CONNECT_URL', ''),
    'NODE_RELAY_URL': os.getenv('REMOTE_DESKTOP_NODE_RELAY_URL', ''),
    'GATEWAY_VERIFY_SECRET': os.getenv('REMOTE_DESKTOP_GATEWAY_VERIFY_SECRET', ''),
    'SESSION_TTL': int(os.getenv('REMOTE_DESKTOP_SESSION_TTL', '600')),
    'SESSION_MAX_TTL': int(os.getenv('REMOTE_DESKTOP_SESSION_MAX_TTL', '3600')),
}

PLUGIN_NODE_TCP_RELAY_BIND_HOST = os.getenv('PLUGIN_NODE_TCP_RELAY_BIND_HOST', '0.0.0.0')
PLUGIN_NODE_TCP_RELAY_PUBLIC_HOST = os.getenv('PLUGIN_NODE_TCP_RELAY_PUBLIC_HOST', '')
PLUGIN_NODE_TCP_RELAY_PORT_START = int(os.getenv('PLUGIN_NODE_TCP_RELAY_PORT_START', '22000'))
PLUGIN_NODE_TCP_RELAY_PORT_END = int(os.getenv('PLUGIN_NODE_TCP_RELAY_PORT_END', '22063'))

# Runtime 控制面仅承载小型签名管理请求；插件数据面不经过 Django。
RUNTIME_GATEWAY_CONTROL_URL = os.getenv(
    "RUNTIME_GATEWAY_CONTROL_URL",
    "http://runtime_gateway:8080",
)
RUNTIME_CONTROL_SECRET_FILE = os.getenv(
    "RUNTIME_CONTROL_SECRET_FILE",
    "/run/secrets/runtime_control_hmac",
)
RUNTIME_GATEWAY_CONTROL_TIMEOUT = float(
    os.getenv("RUNTIME_GATEWAY_CONTROL_TIMEOUT", "90")
)
# 需先上线兼容的 Gateway 与 Agent；关闭状态保留旧版宿主行为。
RUNTIME_SAFE_IMAGE_PREPARATION_ENABLED = os.getenv("RUNTIME_SAFE_IMAGE_PREPARATION_ENABLED", "0") == "1"
RUNTIME_CA_CERTIFICATE_FILE = os.getenv(
    "RUNTIME_CA_CERTIFICATE_FILE",
    "/run/secrets/runtime_ca",
)
RUNTIME_CA_PRIVATE_KEY_FILE = os.getenv(
    "RUNTIME_CA_PRIVATE_KEY_FILE",
    "/run/secrets/runtime_ca_private_key",
)
RUNTIME_ALLOWED_AGENT_DIGESTS = tuple(
    value.strip()
    for value in os.getenv("RUNTIME_ALLOWED_AGENT_DIGESTS", "").split(",")
    if value.strip()
)
RUNTIME_PANEL_LOCAL_CA_CERTIFICATE_FILE = os.getenv(
    "RUNTIME_PANEL_LOCAL_CA_CERTIFICATE_FILE",
    "/run/secrets/runtime_ca",
)
RUNTIME_PANEL_LOCAL_AGENT_CERTIFICATE_FILE = os.getenv(
    "RUNTIME_PANEL_LOCAL_AGENT_CERTIFICATE_FILE",
    "/run/secrets/runtime_agent_certificate",
)
RUNTIME_PANEL_LOCAL_TRUSTED_HOSTS_FILE = os.getenv(
    "RUNTIME_PANEL_LOCAL_TRUSTED_HOSTS_FILE",
    "/run/secrets/runtime_trusted_hosts",
)
RUNTIME_PANEL_LOCAL_IMAGE_CATALOG_FILE = os.getenv(
    "RUNTIME_PANEL_LOCAL_IMAGE_CATALOG_FILE",
    "/run/secrets/runtime_image_catalog",
)
RUNTIME_PANEL_HOST_ID = os.getenv("RUNTIME_PANEL_HOST_ID", "")
RUNTIME_PANEL_HOST_INSTANCE_ID = os.getenv(
    "RUNTIME_PANEL_HOST_INSTANCE_ID",
    "",
)
RUNTIME_PANEL_ARCHITECTURE = os.getenv(
    "RUNTIME_PANEL_ARCHITECTURE",
    "x86_64",
)
RUNTIME_PANEL_AGENT_VERSION = os.getenv(
    "RUNTIME_PANEL_AGENT_VERSION",
    "1.0.0",
)
RUNTIME_PANEL_AGENT_DIGEST = os.getenv(
    "RUNTIME_PANEL_AGENT_DIGEST",
    os.getenv("RUNTIME_AGENT_DIGEST", ""),
)
RUNTIME_PANEL_HOST_DISPLAY_NAME = os.getenv(
    "RUNTIME_PANEL_HOST_DISPLAY_NAME",
    "Panel Local Runtime",
)
RUNTIME_PANEL_POOL_NAME = os.getenv(
    "RUNTIME_PANEL_POOL_NAME",
    "Panel Local",
)
RUNTIME_PANEL_CPU_CAPACITY_MILLICORES = int(
    os.getenv("RUNTIME_PANEL_CPU_CAPACITY_MILLICORES", "4000")
)
RUNTIME_PANEL_MEMORY_CAPACITY_BYTES = int(
    os.getenv("RUNTIME_PANEL_MEMORY_CAPACITY_BYTES", str(8 * 1024**3))
)
RUNTIME_PANEL_DISK_CAPACITY_BYTES = int(
    os.getenv("RUNTIME_PANEL_DISK_CAPACITY_BYTES", str(100 * 1024**3))
)
RUNTIME_PANEL_MAX_RUNNING = int(
    os.getenv("RUNTIME_PANEL_MAX_RUNNING", "4")
)
RUNTIME_PANEL_MAX_STARTING = int(
    os.getenv("RUNTIME_PANEL_MAX_STARTING", "2")
)
RUNTIME_GATEWAY_SERVER_NAME = os.getenv("RUNTIME_GATEWAY_SERVER_NAME", "")
RUNTIME_GATEWAY_CERTIFICATE_SHA256 = os.getenv(
    "RUNTIME_GATEWAY_CERTIFICATE_SHA256",
    "",
)
RUNTIME_GATEWAY_CONTROL_PORT = int(
    os.getenv("RUNTIME_GATEWAY_CONTROL_PORT", "8443")
)
RUNTIME_GATEWAY_CONTROL_PUBLIC_HOST = os.getenv(
    "RUNTIME_GATEWAY_CONTROL_PUBLIC_HOST",
    RUNTIME_GATEWAY_SERVER_NAME,
)
RUNTIME_TICKET_KEY_ID = os.getenv(
    "RUNTIME_TICKET_KEY_ID",
    "runtime-key-1",
)
RUNTIME_TICKET_PRIVATE_KEY_FILE = os.getenv(
    "RUNTIME_TICKET_PRIVATE_KEY_FILE",
    "/run/secrets/runtime_ticket_private_key",
)
# 由宿主机管理员维护的可选信任配置，插件不可修改。
RUNTIME_MANAGED_IMAGE_POLICIES_FILE = os.getenv("RUNTIME_MANAGED_IMAGE_POLICIES_FILE", "")
RUNTIME_RELEASE_PUBLIC_KEYS_FILE = os.getenv(
    "RUNTIME_RELEASE_PUBLIC_KEYS_FILE",
    "/run/secrets/runtime_release_public_keys.json",
)
RUNTIME_RELEASE_ATTESTATION_MAX_AGE_SECONDS = int(
    os.getenv("RUNTIME_RELEASE_ATTESTATION_MAX_AGE_SECONDS", "604800")
)

# DRF 接口框架配置
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'src.middleware.JWTAuthentication.JWTAuthentication',
    ],
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.IsAuthenticated',
    ],
    'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.PageNumberPagination',
    'PAGE_SIZE': 20,
    'DEFAULT_RENDERER_CLASSES': [
        'src.util.renderers.TenonJSONRenderer',
    ],
    'EXCEPTION_HANDLER': 'src.util.drfExceptionHandler.exception_handler',
    'DEFAULT_SCHEMA_CLASS': 'drf_spectacular.openapi.AutoSchema',
}

SPECTACULAR_SETTINGS = {
    'TITLE': 'Tenon API',
    'DESCRIPTION': 'Tenon 后端 API 文档',
    'VERSION': '1.0.0',
    'SERVE_INCLUDE_SCHEMA': False,
}
# 内置插件根：随源码交付（四家族组为 git 子模块挂载目录，单插件与 devtools/ 平铺）；
# 只读，禁止被安装/卸载流程修改。
BUILTIN_PLUGINS_DIR = os.path.join(BASE_DIR, 'src', 'plugins')
# 外置插件根：用户通过上传或 Git 安装的插件运行时目录（可写）。
PLUGINS_DIR = os.path.join(BASE_DIR, 'plugins')

LOGGING_CONFIG = None

# 将标准库日志通过 InterceptHandler 统一汇入 Loguru，并与 util.logger 共用 LOG_LEVEL，
# 使控制台、文件 sink 与标准库日志等级口径一致。
logging.basicConfig(handlers=[InterceptHandler()], level=getattr(logging, resolve_log_level(), logging.INFO))

for logger_name in logging.root.manager.loggerDict.keys():
    logging.getLogger(logger_name).disabled = True

# APScheduler 会在每次健康的周期任务执行时打印 INFO；调至 WARNING 保留故障日志同时避免刷屏。
logging.getLogger('apscheduler').setLevel(logging.WARNING)


def _validate_production_config():
    """在非 ``DEBUG`` 模式下检查并输出不安全默认配置告警。"""
    if DEBUG:
        return
    warnings = []
    if S3['ACCESS_KEY'] in {'rustfsadmin', 'minioadmin'}:
        warnings.append('S3_ACCESS_KEY 使用默认值')
    if S3['SECRET_KEY'] in {'rustfsadmin', 'minioadmin'}:
        warnings.append('S3_SECRET_KEY 使用默认值')
    if TDENGINE['PASSWORD'] == 'taosdata':
        warnings.append('TDENGINE_PASSWORD 使用默认值 taosdata')
    if not ALLOWED_HOSTS:
        warnings.append('ALLOWED_HOSTS 为空，服务将无法接受任何请求')
    elif ALLOWED_HOSTS == ["*"]:
        warnings.append('ALLOWED_HOSTS 为 ["*"]，建议通过 ALLOWED_HOSTS 环境变量限制为实际域名')
    if not REMOTE_DESKTOP['GATEWAY_VERIFY_SECRET']:
        warnings.append('REMOTE_DESKTOP_GATEWAY_VERIFY_SECRET 未配置')
    if warnings:
        import sys
        msg = '生产环境配置安全警告:\n' + '\n'.join(f'  - {w}' for w in warnings)
        Log.warning(msg)
        # 不阻断启动，仅输出醒目警告。
        print(f'\033[93m{msg}\033[0m', file=sys.stderr)


_validate_production_config()

# 专用的宿主独占不可变对象存储；禁止复用通用 S3 bucket。
# 除非所有服务端受控的身份、策略与配额均已配置，否则保持禁用。
GUARDED_OBJECT_STORAGE = {
    "ENABLED": _as_bool(os.getenv("TENON_GUARDED_STORAGE_ENABLED"), False),
    "ENDPOINT": os.getenv("TENON_GUARDED_STORAGE_ENDPOINT", ""),
    "BUCKET": os.getenv("TENON_GUARDED_STORAGE_BUCKET", ""),
    "ACCESS_KEY": os.getenv("TENON_GUARDED_STORAGE_ACCESS_KEY", ""),
    "SECRET_KEY": os.getenv("TENON_GUARDED_STORAGE_SECRET_KEY", ""),
    "POLICY_SHA256": os.getenv("TENON_GUARDED_STORAGE_POLICY_SHA256", ""),
    "OWNER_QUOTAS_JSON": os.getenv("TENON_GUARDED_STORAGE_OWNER_QUOTAS_JSON", "{}"),
}

if GUARDED_OBJECT_STORAGE["BUCKET"] and GUARDED_OBJECT_STORAGE["BUCKET"] == S3["BUCKET"]:
    raise ValueError("ordinary storage cannot target reserved guarded bucket")
