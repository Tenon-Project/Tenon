import re

# SQL 安全：数据库名白名单正则，仅允许字母、数字、下划线。
_DB_NAME_RE = re.compile(r'^[a-zA-Z0-9_]+$')


def _safe_db_name(name: str) -> str:
    """校验并返回安全的数据库名。

    Args:
        name: 待校验的数据库名称。

    Returns:
        校验通过的数据库名称。

    Raises:
        ValueError: 数据库名为空或包含非法字符时抛出。
    """
    if not name or not _DB_NAME_RE.match(name):
        raise ValueError(f"数据库名不合法: 仅允许字母、数字和下划线")
    return name


def check_db_content(db_type: str, config: dict) -> dict:
    """检查目标数据库是否存在以及是否已有表。

    Args:
        db_type: 数据库后端类型（mysql、oceanbase、postgresql、sqlite）。
        config: 数据库连接配置字典。

    Returns:
        包含 ``exists``、``tables``、``has_content`` 的字典；出错时附带 ``error``。
    """
    try:
        if db_type in {'mysql', 'oceanbase'}:
            return _check_mysql(config)
        elif db_type == 'postgresql':
            return _check_postgresql(config)
        return {'exists': False, 'tables': [], 'has_content': False}
    except Exception as e:
        return {'exists': False, 'tables': [], 'has_content': False, 'error': str(e)}


def create_database(db_type: str, config: dict) -> tuple[bool, str]:
    """在目标数据库不存在时自动创建数据库。

    Args:
        db_type: 数据库后端类型（mysql、oceanbase、postgresql）。
        config: 数据库连接配置字典。

    Returns:
        二元组 ``(是否成功, 消息)``。
    """
    try:
        if db_type in {'mysql', 'oceanbase'}:
            return _create_mysql(config)
        elif db_type == 'postgresql':
            return _create_postgresql(config)
        return False, "不支持的数据库类型"
    except Exception as e:
        return False, f"创建数据库失败: {e}"


def _check_mysql(config: dict) -> dict:
    """检查 MySQL 或 OceanBase 数据库是否存在并列出其数据表。

    Args:
        config: 数据库连接配置字典。

    Returns:
        包含 ``exists``、``tables``、``has_content`` 的字典。
    """
    import pymysql
    conn = pymysql.connect(
        host=config.get('host', 'localhost'),
        port=int(config.get('port', 2881 if config.get('type') == 'oceanbase' else 3306)),
        user=config.get('user', 'root'),
        password=config.get('password', ''),
    )
    try:
        cursor = conn.cursor()
        db_name = config.get('name', '')
        # SHOW DATABASES LIKE 使用参数化查询
        cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
        if not cursor.fetchone():
            return {'exists': False, 'tables': [], 'has_content': False}

        # USE 是标识符，不能用参数化；通过白名单正则防御注入
        safe_name = _safe_db_name(db_name)
        cursor.execute(f"USE `{safe_name}`")
        cursor.execute("SHOW TABLES")
        tables = [row[0] for row in cursor.fetchall()]
        return {
            'exists': True,
            'tables': tables,
            'has_content': len(tables) > 0,
        }
    finally:
        conn.close()


def _check_postgresql(config: dict) -> dict:
    """检查 PostgreSQL 数据库是否存在并列出 public schema 下的表。

    Args:
        config: 数据库连接配置字典。

    Returns:
        包含 ``exists``、``tables``、``has_content`` 的字典。
    """
    import psycopg2
    conn = psycopg2.connect(
        host=config.get('host', 'localhost'),
        port=int(config.get('port', 5432)),
        user=config.get('user', 'postgres'),
        password=config.get('password', ''),
        dbname='postgres',
    )
    conn.autocommit = True
    try:
        cursor = conn.cursor()
        db_name = config.get('name', '')
        cursor.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db_name,))
        if not cursor.fetchone():
            return {'exists': False, 'tables': [], 'has_content': False}

        conn.close()
        conn = psycopg2.connect(
            host=config.get('host', 'localhost'),
            port=int(config.get('port', 5432)),
            user=config.get('user', 'postgres'),
            password=config.get('password', ''),
            dbname=db_name,
        )
        cursor = conn.cursor()
        cursor.execute("""
            SELECT tablename FROM pg_tables
            WHERE schemaname = 'public'
        """)
        tables = [row[0] for row in cursor.fetchall()]
        return {
            'exists': True,
            'tables': tables,
            'has_content': len(tables) > 0,
        }
    finally:
        conn.close()


def _create_mysql(config: dict) -> tuple[bool, str]:
    """使用 utf8mb4 字符集创建 MySQL 或 OceanBase 数据库。

    Args:
        config: 数据库连接配置字典。

    Returns:
        二元组 ``(是否成功, 消息)``。
    """
    import pymysql
    db_name = config.get('name', '')
    try:
        safe_name = _safe_db_name(db_name)
    except ValueError as e:
        return False, str(e)

    conn = pymysql.connect(
        host=config.get('host', 'localhost'),
        port=int(config.get('port', 2881 if config.get('type') == 'oceanbase' else 3306)),
        user=config.get('user', 'root'),
        password=config.get('password', ''),
    )
    try:
        cursor = conn.cursor()
        # CREATE DATABASE 是标识符，不能用参数化；通过白名单正则防御注入
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{safe_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
        return True, f"数据库 {safe_name} 创建成功"
    finally:
        conn.close()


def _create_postgresql(config: dict) -> tuple[bool, str]:
    """在 PostgreSQL 数据库不存在时创建该数据库。

    Args:
        config: 数据库连接配置字典。

    Returns:
        二元组 ``(是否成功, 消息)``。
    """
    import psycopg2
    db_name = config.get('name', '')
    try:
        safe_name = _safe_db_name(db_name)
    except ValueError as e:
        return False, str(e)

    conn = psycopg2.connect(
        host=config.get('host', 'localhost'),
        port=int(config.get('port', 5432)),
        user=config.get('user', 'postgres'),
        password=config.get('password', ''),
        dbname='postgres',
    )
    conn.autocommit = True
    try:
        cursor = conn.cursor()
        # CREATE DATABASE 是标识符，不能用参数化；通过白名单正则防御注入
        cursor.execute(f'CREATE DATABASE "{safe_name}"')
        return True, f"数据库 {safe_name} 创建成功"
    except psycopg2.errors.DuplicateDatabase:
        return True, f"数据库 {safe_name} 已存在"
    finally:
        conn.close()
