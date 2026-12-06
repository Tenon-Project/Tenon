from __future__ import annotations

import smtplib

import requests

from src.apps.core.validation.network_rules import (
    ResolvedOutboundUrl,
    pinned_requests_session,
    pinned_urllib3_poolmanager,
)


def _connection_host(config: dict, field: str = 'host', default: str = 'localhost') -> str:
    """优先使用安装 API 固定的解析地址，禁止连接库再次解析输入主机名。"""
    return str(config.get('_pinned_host') or config.get(field) or default)


class _PinnedSMTP(smtplib.SMTP):
    """SMTP TCP 连接固定到 IP，STARTTLS 仍使用原始域名作为 SNI。"""

    def __init__(self, host: str, port: int, *, pinned_address: str, timeout: int):
        self._pinned_address = pinned_address
        super().__init__(host=host, port=port, timeout=timeout)

    def _get_socket(self, host, port, timeout):
        return super()._get_socket(self._pinned_address, port, timeout)


class _PinnedSMTPSSL(smtplib.SMTP_SSL):
    """SMTP over TLS 的固定连接版本，保留原始域名的证书/SNI 语义。"""

    def __init__(self, host: str, port: int, *, pinned_address: str, timeout: int):
        self._pinned_address = pinned_address
        super().__init__(host=host, port=port, timeout=timeout)

    def _get_socket(self, host, port, timeout):
        new_socket = smtplib.SMTP._get_socket(self, self._pinned_address, port, timeout)
        return self.context.wrap_socket(new_socket, server_hostname=self._host)


def test_database_connection(database_config: dict | None) -> tuple[bool, str]:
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
