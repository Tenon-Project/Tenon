import copy
import secrets

from django.conf import settings
from django.core.cache import caches
from django.db import connections

from src.apps.install.api.config_manager import (
    build_database_url,
    build_redis_url,
    generate_bundle_signing_private_key,
    generate_config_encryption_key,
    parse_bool,
)
from Tenon.table_prefix import set_table_prefix
from Tenon.postgres_pool import close_runtime_database_connections
from src.util.logger import Log


DEFAULT_S3_SETTINGS = {
    # 空 endpoint 即本地文件系统模式（apps.s3_storage）；向导留空则不启用 S3。
    'ENDPOINT': '',
    'PUBLIC_ENDPOINT': '',
    'ACCESS_KEY': 'rustfsadmin',
    'SECRET_KEY': 'rustfsadmin',
    'BUCKET': 'file-distribution',
    'SECURE': False,
    'PUBLIC_SECURE': False,
}
DEFAULT_TDENGINE_SETTINGS = {
    # 空 URL 即主库模式（遥测写降级表）；向导留空则不启用 TDengine。
    'URL': '',
    'USER': 'root',
    'PASSWORD': 'taosdata',
    'DATABASE': 'tenon',
    'KEEP_DAYS': 180,
}
DEFAULT_CONTAINER_REGISTRY_SETTINGS = {
    'HOST': 'localhost:5000',
    'SCHEME': 'http',
    'SERVICE_URL': 'http://registry:5000',
    'STORAGE_PREFIX': '',
    'USERNAME': '',
    'PASSWORD': '',
}


def normalize_database_config(data: dict | None) -> dict:
    """将原始数据库配置输入规范化为统一字典。

    Args:
        data: 原始数据库配置字典或 None。

    Returns:
        填充默认端口后的规范化数据库配置字典。
    """
    data = data or {}
    db_type = data['type'] if data.get('type') is not None else 'sqlite'
    if db_type == 'sqlite':
        return {'type': 'sqlite', 'prefix': data.get('prefix', '')}

    default_port = 2881 if db_type == 'oceanbase' else 3306 if db_type == 'mysql' else 5432
    return {
        'type': db_type,
        'host': data.get('host', 'localhost'),
        'port': int(data.get('port') or default_port),
        'user': data.get('user', ''),
        'password': data.get('password', ''),
        'name': data.get('name', ''),
        'prefix': data.get('prefix', ''),
    }


def normalize_redis_config(data: dict | None) -> dict:
    """将原始 Redis 配置输入规范化为统一字典。

    Args:
        data: 原始 Redis 配置字典或 None。

    Returns:
        规范化后的 Redis 配置字典；未提供时返回空字典。
    """
    data = data or {}
    if not data:
        return {}
    return {
        'host': data.get('host', 'localhost'),
        'port': int(data.get('port') or 6379),
        'password': data.get('password', ''),
        'db': int(data.get('db') or 0),
    }


def normalize_s3_config(data: dict | None) -> dict:
    """将原始 S3 配置输入规范化为统一字典。

    Args:
        data: 原始 S3 配置字典或 None。

    Returns:
        规范化后的 S3 配置字典；未提供时返回空字典。
    """
    data = data or {}
    if not data:
        return {}

    endpoint = data['endpoint']
    if not endpoint and data.get('host'):
        endpoint = f"{data.get('host')}:{data.get('port', 9000)}"

    result = {
        # 空 endpoint 即本地文件系统模式；仅在显式提供（或 host:port）时启用 S3。
        'endpoint': endpoint,
        'access_key': data.get('access_key', ''),
        'secret_key': data.get('secret_key', ''),
        'bucket': data.get('bucket', 'file-distribution'),
        'secure': parse_bool(data.get('secure'), False),
    }
    if data.get('public_endpoint'):
        result['public_endpoint'] = data.get('public_endpoint')
    if 'public_secure' in data:
        result['public_secure'] = parse_bool(data.get('public_secure'), parse_bool(data.get('secure'), False))
    return result


def normalize_tdengine_config(data: dict | None) -> dict:
    """将原始 TDengine 配置输入规范化为统一字典。

    Args:
        data: 原始 TDengine 配置字典或 None。

    Returns:
        规范化后的 TDengine 配置字典；未提供时返回空字典。
    """
    data = data or {}
    if not data:
        return {}

    return {
        'url': data.get('url', ''),
        'user': data.get('user', ''),
        'password': data.get('password', ''),
        'database': data.get('database', ''),
        'keep_days': int(data.get('keep_days') or 180),
    }


def normalize_container_registry_config(data: dict | None) -> dict:
    """将原始容器镜像仓库配置输入规范化为统一字典。

    Args:
        data: 原始镜像仓库配置字典或 None。

    Returns:
        规范化后的镜像仓库配置字典；未提供时返回空字典。
    """
    data = data or {}
    if not data:
        return {}

    return {
        'host': data.get('host') or 'localhost:5000',
        'scheme': data.get('scheme') or 'http',
        'service_url': data.get('service_url') or 'http://registry:5000',
        'storage_prefix': data.get('storage_prefix') or '',
        'username': data.get('username', ''),
        'password': data.get('password', ''),
    }


def extract_s3_config(data: dict) -> dict:
    """提取安装载荷中的 S3 存储配置；旧字段名 ``minio`` 兼容读取。

    Args:
        data: 安装请求载荷字典。

    Returns:
        规范化后的 S3 配置字典；未提供时返回空字典。
    """
    external_data = data.get('external') or {}
    if data.get('s3'):
        return normalize_s3_config(data.get('s3'))
    if data.get('minio'):
        return normalize_s3_config(data.get('minio'))
    if isinstance(external_data, dict) and external_data.get('s3'):
        return normalize_s3_config(external_data.get('s3'))
    if isinstance(external_data, dict) and external_data.get('minio'):
        return normalize_s3_config(external_data.get('minio'))
    if isinstance(external_data, dict) and any(
        key in external_data for key in ('endpoint', 'public_endpoint', 'access_key', 'secret_key', 'bucket', 'secure', 'public_secure')
    ):
        return normalize_s3_config(external_data)
    return {}


def extract_tdengine_config(data: dict) -> dict:
    """从安装载荷中提取 TDengine 配置。

    Args:
        data: 安装请求载荷字典。

    Returns:
        规范化后的 TDengine 配置字典；未提供时返回空字典。
    """
    external_data = data.get('external') or {}
    if data.get('tdengine'):
        return normalize_tdengine_config(data.get('tdengine'))
    if isinstance(external_data, dict) and external_data.get('tdengine'):
        return normalize_tdengine_config(external_data.get('tdengine'))
    if isinstance(external_data, dict) and any(
        key in external_data for key in ('url', 'database', 'keep_days')
    ):
        return normalize_tdengine_config(external_data)
    return {}


def extract_container_registry_config(data: dict) -> dict:
    """从安装载荷中提取容器镜像仓库配置。

    Args:
        data: 安装请求载荷字典。

    Returns:
        规范化后的镜像仓库配置字典；未提供时返回空字典。
    """
    external_data = data.get('external') or {}
    if data.get('container_registry'):
        return normalize_container_registry_config(data.get('container_registry'))
    if isinstance(external_data, dict) and external_data.get('container_registry'):
        return normalize_container_registry_config(external_data.get('container_registry'))
    if isinstance(external_data, dict) and any(
        key in external_data for key in ('registry_host', 'registry_scheme', 'registry_service_url', 'registry_storage_prefix')
    ):
        return normalize_container_registry_config({
            'host': external_data.get('registry_host'),
            'scheme': external_data.get('registry_scheme'),
            'service_url': external_data.get('registry_service_url'),
            'storage_prefix': external_data.get('registry_storage_prefix'),
            'username': external_data.get('registry_username', ''),
            'password': external_data.get('registry_password', ''),
        })
    return {}


def _ensure_django52_database_defaults(database_settings: dict) -> dict:
    """补齐 Django 5.2 直连索引所需的连接配置缺省键。

    本函数结果经 ``apply_runtime_config`` 直接赋给 ``settings.DATABASES`` 与
    ``connections.settings``，绕过 ``ConnectionHandler.configure_settings`` 的
    缺省填充；postgresql 后端在 ``ensure_connection`` 直接索引 ``TIME_ZONE``、
    ``pool`` 直接索引 ``OPTIONS``，缺失时首装 migrate 即 KeyError。

    Args:
        database_settings: 待原地补齐缺省键的数据库设置字典。

    Returns:
        补齐后的数据库设置字典。
    """
    database_settings.setdefault('ATOMIC_REQUESTS', False)
    database_settings.setdefault('AUTOCOMMIT', True)
    database_settings.setdefault('CONN_MAX_AGE', 0)
    database_settings.setdefault('CONN_HEALTH_CHECKS', False)
    database_settings.setdefault('OPTIONS', {})
    database_settings.setdefault('TIME_ZONE', None)
    for setting in ('NAME', 'USER', 'PASSWORD', 'HOST', 'PORT'):
        database_settings.setdefault(setting, None)
    return database_settings


def build_database_settings(database_config: dict | None) -> dict:
    """构建 Django ``DATABASES['default']`` 配置字典。

    Args:
        database_config: 原始或规范化后的数据库配置字典或 None。

    Returns:
        符合 Django 格式要求的数据库设置字典。
    """
    database_config = normalize_database_config(database_config)
    db_type = database_config.get('type', 'sqlite')

    if db_type in {'mysql', 'oceanbase'}:
        return _ensure_django52_database_defaults({
            'ENGINE': (
                'Tenon.db_backends.oceanbase'
                if db_type == 'oceanbase'
                else 'django.db.backends.mysql'
            ),
            'NAME': database_config.get('name', 'tenon'),
            'USER': database_config.get('user', 'root'),
            'PASSWORD': database_config.get('password', ''),
            'HOST': database_config.get('host', 'localhost'),
            'PORT': str(database_config.get('port', 2881 if db_type == 'oceanbase' else 3306)),
            'OPTIONS': {'charset': 'utf8mb4'},
        })

    if db_type == 'postgresql':
        return _ensure_django52_database_defaults({
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': database_config.get('name', 'tenon'),
            'USER': database_config.get('user', 'postgres'),
            'PASSWORD': database_config.get('password', ''),
            'HOST': database_config.get('host', 'localhost'),
            'PORT': str(database_config.get('port', 5432)),
        })

    return _ensure_django52_database_defaults({
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': settings.SQLITE_DB_PATH,
    })


def build_cache_settings(redis_config: dict | None) -> dict:
    """构建适用于 Redis 的 Django ``CACHES['default']`` 配置字典。

    Args:
        redis_config: 原始或规范化后的 Redis 配置字典或 None。

    Returns:
        Django Redis 缓存设置字典。
    """
    redis_config = normalize_redis_config(redis_config)
    redis_url = build_redis_url(redis_config) if redis_config else 'redis://localhost:6379'
    return {
        'BACKEND': 'django.core.cache.backends.redis.RedisCache',
        'LOCATION': redis_url,
    }


def build_s3_settings(s3_config: dict | None) -> dict:
    """构建运行时 ``settings.S3`` 配置字典。

    Args:
        s3_config: 原始或规范化后的 S3 配置字典或 None。

    Returns:
        运行时 S3 设置字典。
    """
    s3_config = normalize_s3_config(s3_config)
    from src.util.s3Utils import assert_not_guarded_bucket
    assert_not_guarded_bucket(s3_config.get('bucket', 'file-distribution'))
    return {
        # 空 endpoint 即本地文件系统模式（不做 S3 回迁）。
        'ENDPOINT': s3_config.get('endpoint', ''),
        'PUBLIC_ENDPOINT': s3_config.get('public_endpoint') or s3_config.get('endpoint', ''),
        'ACCESS_KEY': s3_config.get('access_key', 'rustfsadmin'),
        'SECRET_KEY': s3_config.get('secret_key', 'rustfsadmin'),
        'BUCKET': s3_config.get('bucket', 'file-distribution'),
        'SECURE': parse_bool(s3_config.get('secure'), False),
        'PUBLIC_SECURE': parse_bool(s3_config.get('public_secure'), parse_bool(s3_config.get('secure'), False)),
    }


def build_tdengine_settings(tdengine_config: dict | None) -> dict:
    """构建运行时 ``settings.TDENGINE`` 配置字典。

    Args:
        tdengine_config: 原始或规范化后的 TDengine 配置字典或 None。

    Returns:
        运行时 TDengine 设置字典。
    """
    tdengine_config = normalize_tdengine_config(tdengine_config)
    return {
        # 空 URL 即主库模式（遥测写降级表，不做 TDengine 回迁）。
        'URL': tdengine_config.get('url', ''),
        'USER': tdengine_config.get('user', 'root'),
        'PASSWORD': tdengine_config.get('password') if tdengine_config.get('password') is not None else 'taosdata',
        'DATABASE': tdengine_config.get('database', 'tenon'),
        'KEEP_DAYS': int(tdengine_config.get('keep_days') or 180),
    }


def build_container_registry_settings(container_registry_config: dict | None) -> dict:
    """构建运行时 ``settings.CONTAINER_REGISTRY`` 配置字典。

    Args:
        container_registry_config: 原始或规范化后的镜像仓库配置字典或 None。

    Returns:
        运行时镜像仓库设置字典。
    """
    container_registry_config = normalize_container_registry_config(container_registry_config)
    return {
        'HOST': container_registry_config.get('host', 'localhost:5000'),
        'SCHEME': container_registry_config.get('scheme', 'http'),
        'SERVICE_URL': container_registry_config.get('service_url', 'http://registry:5000'),
        'STORAGE_PREFIX': container_registry_config.get('storage_prefix', ''),
        'USERNAME': container_registry_config.get('username', ''),
        'PASSWORD': container_registry_config.get('password', ''),
    }


def build_config_to_save(data: dict) -> dict:
    """构建待持久化并激活的完整安装配置字典。

    Args:
        data: 安装请求载荷字典。

    Returns:
        附带新生成安全密钥的规范化配置字典。
    """
    database_data = normalize_database_config(data.get('database'))
    redis_data = normalize_redis_config(data.get('redis'))
    s3_data = extract_s3_config(data)
    tdengine_data = extract_tdengine_config(data)
    container_registry_data = extract_container_registry_config(data)

    config = {
        'database': database_data,
        'redis': redis_data,
        's3': s3_data,
        'tdengine': tdengine_data,
        'container_registry': container_registry_data,
        'security': {
            'django_secret_key': secrets.token_urlsafe(64),
            'jwt_secret': secrets.token_urlsafe(64),
            # 配置自举根密钥：独立于 django_secret_key，用于加解密其余敏感字段。
            # 缺了它就只能回落到 SECRET_KEY 派生，而 SECRET_KEY 会在重装时轮换，
            # 导致既有密文全部不可读。
            'config_encryption_key': generate_config_encryption_key(),
            # 节点插件 bundle 的发布私钥；安装时生成并随 config.json 加密持久化，
            # 使生产环境无需额外注入 PLUGIN_BUNDLE_SIGNING_* 即可完成节点安装。
            'bundle_signing_private_key': generate_bundle_signing_private_key(),
        },
        'installed': True,
    }

    db_type = database_data.get('type', 'sqlite')
    if db_type != 'sqlite':
        config['database']['url'] = build_database_url(db_type, database_data)
    if redis_data:
        config['redis']['url'] = build_redis_url(redis_data)

    return config


def apply_runtime_config(config: dict):
    """在运行时原地切换数据库、缓存、Channel 层、存储、遥测与 JWT 设置。

    Args:
        config: 待激活的安装配置字典。
    """
    database_settings = build_database_settings(config.get('database'))
    cache_settings = build_cache_settings(config.get('redis'))
    redis_url = config.get('redis', {}).get('url') or (build_redis_url(config.get('redis') or {}) if config.get('redis') else 'redis://localhost:6379')

    close_runtime_database_connections(connections)
    settings.DATABASES['default'] = database_settings
    settings.DB_TABLE_PREFIX = config.get('database', {}).get('prefix', '')
    set_table_prefix(settings.DB_TABLE_PREFIX)
    connections.settings['default'] = database_settings
    try:
        del connections['default']
    except AttributeError:
        pass

    caches.close_all()
    settings.CACHES['default'] = cache_settings
    caches.settings['default'] = cache_settings
    try:
        del caches['default']
    except AttributeError:
        pass

    settings.CHANNEL_LAYERS['default'] = {
        'BACKEND': 'channels_redis.core.RedisChannelLayer',
        'CONFIG': {'hosts': [redis_url]},
    }
    settings.S3 = build_s3_settings(config.get('s3') or config.get('minio'))
    settings.TDENGINE = build_tdengine_settings(config.get('tdengine'))
    settings.CONTAINER_REGISTRY = build_container_registry_settings(config.get('container_registry'))

    # 更新 JWT 签名密钥（安装流程生成新的 jwt_secret 时必须同步到运行时）
    security_config = config.get('security') or {}
    if security_config.get('jwt_secret'):
        settings.JWT_SECRET_KEY = security_config['jwt_secret']
        import src.util.jwtUtils as _jwt_utils
        _jwt_utils.JWT_SECRET = settings.JWT_SECRET_KEY

    _refresh_tdengine_client()


def apply_runtime_services(config: dict):
    """仅切换非数据库的运行时服务设置，不更换当前数据库连接。

    Args:
        config: 待激活的安装配置字典。
    """
    settings.DB_TABLE_PREFIX = config.get('database', {}).get('prefix', '')
    set_table_prefix(settings.DB_TABLE_PREFIX)

    redis_config = config.get('redis') or {}
    if redis_config:
        cache_settings = build_cache_settings(redis_config)
        redis_url = redis_config.get('url') or build_redis_url(redis_config)
        caches.close_all()
        settings.CACHES['default'] = cache_settings
        caches.settings['default'] = cache_settings
        try:
            del caches['default']
        except AttributeError:
            pass
        settings.CHANNEL_LAYERS['default'] = {
            'BACKEND': 'channels_redis.core.RedisChannelLayer',
            'CONFIG': {'hosts': [redis_url]},
        }

    if config.get('s3') or config.get('minio'):
        settings.S3 = build_s3_settings(config.get('s3') or config.get('minio'))
    if config.get('tdengine'):
        settings.TDENGINE = build_tdengine_settings(config.get('tdengine'))
        _refresh_tdengine_client()
    if config.get('container_registry'):
        settings.CONTAINER_REGISTRY = build_container_registry_settings(config.get('container_registry'))


def capture_runtime_config() -> dict:
    """快照当前运行时服务配置，以便安装失败时回滚。

    Returns:
        包含可变运行时服务配置的深拷贝字典。
    """
    return {
        'database': copy.deepcopy(settings.DATABASES.get('default')),
        'db_table_prefix': settings.DB_TABLE_PREFIX,
        'cache': copy.deepcopy(settings.CACHES.get('default')),
        'channel_layer': copy.deepcopy(settings.CHANNEL_LAYERS.get('default')),
        's3': copy.deepcopy(settings.S3),
        'tdengine': copy.deepcopy(settings.TDENGINE),
        'container_registry': copy.deepcopy(settings.CONTAINER_REGISTRY),
    }


def restore_runtime_config(snapshot: dict):
    """从安装前捕获的快照恢复运行时服务设置。

    Args:
        snapshot: ``capture_runtime_config`` 返回的配置快照字典。
    """
    close_runtime_database_connections(connections)
    settings.DATABASES['default'] = snapshot['database']
    settings.DB_TABLE_PREFIX = snapshot.get('db_table_prefix', '')
    set_table_prefix(settings.DB_TABLE_PREFIX)
    connections.settings['default'] = snapshot['database']
    try:
        del connections['default']
    except AttributeError:
        pass

    caches.close_all()
    settings.CACHES['default'] = snapshot['cache']
    caches.settings['default'] = snapshot['cache']
    try:
        del caches['default']
    except AttributeError:
        pass

    settings.CHANNEL_LAYERS['default'] = snapshot['channel_layer']
    candidate_s3 = snapshot.get('s3') or snapshot.get('minio', settings.S3)
    from src.util.s3Utils import assert_not_guarded_bucket
    assert_not_guarded_bucket(candidate_s3.get('BUCKET'))
    settings.S3 = candidate_s3
    settings.TDENGINE = snapshot['tdengine']
    settings.CONTAINER_REGISTRY = snapshot.get('container_registry', {})
    _refresh_tdengine_client()


def _refresh_tdengine_client():
    """在配置变更后重新初始化共享 TDengine 客户端。"""
    try:
        from src.apps.tdengine.client import tdengine_client
        tdengine_client.reconfigure()
    except Exception as exc:
        Log.warning(f"TDengine 客户端重配置失败: {exc}")
