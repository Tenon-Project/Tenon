from __future__ import annotations

import smtplib

import requests

from src.apps.core.validation.network_rules import (
    ResolvedOutboundUrl,
    pinned_requests_session,
    pinned_urllib3_poolmanager,
)


def _connection_host(config: dict, field: str = 'host', default: str = 'localhost') -> str:
    """优先使用安装 API 固定的解析地址，禁止连接库再次解析输入主机名。

    Args:
        config: 连接配置字典。
        field: 回退的主机名字段名。
        default: 固定地址和字段均缺失时的默认主机名。

    Returns:
        待连接的主机字符串或固定 IP 地址。
    """
    return str(config.get('_pinned_host') or config.get(field) or default)


class _PinnedSMTP(smtplib.SMTP):
    """SMTP TCP 连接固定到 IP，STARTTLS 仍使用原始域名作为 SNI。"""

    def __init__(self, host: str, port: int, *, pinned_address: str, timeout: int):
        """初始化固定 IP 的 SMTP 客户端。

        Args:
            host: 用于 TLS SNI 的原始 SMTP 域名。
            port: SMTP 服务端口。
            pinned_address: 建立 TCP 连接所用的预解析 IP 地址。
            timeout: 套接字超时时间（秒）。
        """
        self._pinned_address = pinned_address
        super().__init__(host=host, port=port, timeout=timeout)

    def _get_socket(self, host, port, timeout):
        """直接向固定 IP 地址建立底层套接字连接。

        Args:
            host: 原始主机名（实际使用固定 IP 替代）。
            port: 目标端口。
            timeout: 套接字超时时间（秒）。

        Returns:
            已连接的套接字实例。
        """
        return super()._get_socket(self._pinned_address, port, timeout)


class _PinnedSMTPSSL(smtplib.SMTP_SSL):
    """SMTP over TLS 的固定连接版本，保留原始域名的证书/SNI 语义。"""

    def __init__(self, host: str, port: int, *, pinned_address: str, timeout: int):
        """初始化固定 IP 的 SMTP over TLS 客户端。

        Args:
            host: 用于 TLS SNI 与证书校验的原始 SMTP 域名。
            port: SMTPS 服务端口。
            pinned_address: 建立 TCP 连接所用的预解析 IP 地址。
            timeout: 套接字超时时间（秒）。
        """
        self._pinned_address = pinned_address
        super().__init__(host=host, port=port, timeout=timeout)

    def _get_socket(self, host, port, timeout):
        """连接固定 IP 并使用原始域名进行 TLS 握手包装。

        Args:
            host: 原始主机名（经 ``self._host`` 保留用于 SNI）。
            port: 目标端口。
            timeout: 套接字超时时间（秒）。

        Returns:
            已完成 TLS 包装的连接套接字实例。
        """
        new_socket = smtplib.SMTP._get_socket(self, self._pinned_address, port, timeout)
        return self.context.wrap_socket(new_socket, server_hostname=self._host)


def test_database_connection(database_config: dict | None) -> tuple[bool, str]:
    """测试已配置数据库后端的连通性。

    Args:
        database_config: 数据库配置字典；为 None 时按 SQLite 处理。

    Returns:
        二元组 ``(是否成功, 详情消息)``。
    """
    database_config = database_config or {'type': 'sqlite'}
    db_type = database_config.get('type', 'sqlite')

    if db_type == 'sqlite':
        return True, "SQLite 使用本地文件，无需网络连接"

    try:
        if db_type in {'mysql', 'oceanbase'}:
            import pymysql
            conn = pymysql.connect(
                host=_connection_host(database_config),
                port=int(database_config.get('port', 2881 if db_type == 'oceanbase' else 3306)),
                user=database_config.get('user', 'root'),
                password=database_config.get('password', ''),
                connect_timeout=5,
            )
            try:
                with conn.cursor() as cursor:
                    cursor.execute("SELECT 1")
            finally:
                conn.close()
            return True, "OceanBase 连接正常" if db_type == 'oceanbase' else "MySQL 连接正常"

        if db_type == 'postgresql':
            import psycopg2
            conn = psycopg2.connect(
                host=_connection_host(database_config),
                port=int(database_config.get('port', 5432)),
                user=database_config.get('user', 'postgres'),
                password=database_config.get('password', ''),
                dbname='postgres',
                connect_timeout=5,
            )
            try:
                with conn.cursor() as cursor:
                    cursor.execute("SELECT 1")
            finally:
                conn.close()
            return True, "PostgreSQL 连接正常"

        return False, "不支持的数据库类型"
    except ImportError as e:
        return False, f"数据库驱动未安装：{e.name}"
    except Exception as e:
        return False, f"数据库连接失败：{e}"


def test_redis_connection(redis_config: dict | None) -> tuple[bool, str]:
    """通过短时读写删探针测试 Redis 连通性。

    Args:
        redis_config: Redis 配置字典；为 None 时跳过。

    Returns:
        二元组 ``(是否成功, 详情消息)``。
    """
    redis_config = redis_config or {}
    if not redis_config:
        return True, "未配置 Redis，跳过连接测试"

    try:
        import redis
        client = redis.Redis(
            host=_connection_host(redis_config),
            port=int(redis_config.get('port', 6379)),
            password=redis_config.get('password') or None,
            db=int(redis_config.get('db') or 0),
            socket_connect_timeout=5,
            socket_timeout=5,
            decode_responses=True,
        )
        key = '_install_test'
        client.set(key, '1', ex=5)
        if client.get(key) != '1':
            return False, "Redis 读写异常"
        client.delete(key)
        return True, "Redis 连接正常"
    except ImportError:
        return False, "redis 库未安装"
    except Exception as e:
        return False, f"Redis 连接失败：{e}"


def test_s3_connection(s3_config: dict | None) -> tuple[bool, str]:
    """在配置了端点时测试 S3 兼容对象存储连通性。

    Args:
        s3_config: S3 配置字典；为 None 时跳过。

    Returns:
        二元组 ``(是否成功, 详情消息)``。
    """
    s3_config = s3_config or {}
    if not s3_config:
        return True, "未配置 S3 存储，跳过连接测试"
    if not str(s3_config.get('endpoint') or '').strip():
        # 空 endpoint 即本地文件系统模式，无连接可测。
        return True, "S3 存储未配置端点（本地文件系统模式），跳过连接测试"

    try:
        from minio import Minio
        target = s3_config.get('_pinned_target')
        http_client = (
            pinned_urllib3_poolmanager(target)
            if isinstance(target, ResolvedOutboundUrl)
            else None
        )
        client = Minio(
            s3_config.get('endpoint', ''),
            access_key=s3_config.get('access_key', ''),
            secret_key=s3_config.get('secret_key', ''),
            secure=bool(s3_config.get('secure', False)),
            http_client=http_client,
        )
        bucket = s3_config.get('bucket', '')
        if bucket:
            client.bucket_exists(bucket)
        else:
            client.list_buckets()
        return True, "S3存储 连接正常"
    except ImportError:
        return False, "S3 SDK 未安装"
    except Exception as e:
        return False, f"S3存储 连接失败：{e}"


def check_tdengine_connection(tdengine_config: dict | None) -> tuple[bool, str]:
    """通过 REST SQL 接口测试 TDengine 连通性。

    Args:
        tdengine_config: TDengine 配置字典；为 None 时跳过。

    Returns:
        二元组 ``(是否成功, 详情消息)``。
    """
    tdengine_config = tdengine_config or {}
    if not tdengine_config or not tdengine_config.get('url'):
        return True, "未配置 TDengine，跳过连接测试"

    try:
        resp = _post_tdengine_rest_sql(tdengine_config)
        if resp.status_code != 200:
            detail = resp.text or ''
            suffix = f"，响应：{detail[:200]}" if detail else ''
            return False, f"TDengine 返回状态码：{resp.status_code}{suffix}"

        try:
            body = resp.json()
        except ValueError:
            return False, "TDengine 响应不是有效 JSON"

        if body.get('code', -1) == 0:
            return True, "TDengine 连接正常"
        return False, f"TDengine SQL 执行失败：{body.get('desc', 'unknown error')}"
    except ImportError:
        return False, "requests 库未安装"
    except Exception as e:
        return False, f"TDengine 连接失败：{e}"


def _post_tdengine_rest_sql(tdengine_config: dict):
    """向 TDengine REST SQL API 发送 ``SELECT SERVER_VERSION()``（如提供则使用固定会话）。

    Args:
        tdengine_config: TDengine 配置字典。

    Returns:
        ``requests`` 返回的 HTTP 响应对象。
    """
    target = tdengine_config.get('_pinned_target')
    client = pinned_requests_session(target) if isinstance(target, ResolvedOutboundUrl) else requests
    try:
        return client.post(
            f"{tdengine_config.get('url').rstrip('/')}/rest/sql",
            auth=(tdengine_config.get('user', ''), tdengine_config.get('password', '')),
            data=b'SELECT SERVER_VERSION()',
            headers={'Content-Type': 'application/json'},
            timeout=5,
        )
    finally:
        if client is not requests:
            client.close()
