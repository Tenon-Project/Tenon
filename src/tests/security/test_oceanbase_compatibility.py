"""OceanBase MySQL 模式兼容性测试：版本判定、DDL 拆分与连接串往返。"""

from types import SimpleNamespace

from Tenon.db_backends.oceanbase.features import DatabaseFeatures
from Tenon.db_backends.oceanbase.schema import DatabaseSchemaEditor
from src.apps.install.api.config_manager import build_database_url, parse_database_url
from src.apps.install.api.runtime_config import build_database_settings
from src.apps.install.api.validators import validate_database_config
from src.apps.install.serializers import DatabaseConfigSerializer


def test_oceanbase_backend_accepts_compatible_server_version_and_transactions():
    """OceanBase 后端接受兼容的服务端版本并支持事务。"""
    features = object.__new__(DatabaseFeatures)
    features.connection = SimpleNamespace(mysql_is_mariadb=False)

    assert DatabaseFeatures.__dict__["minimum_database_version"].func(features) == (5, 7, 25)
    assert DatabaseFeatures.__dict__["supports_transactions"].func(features) is True


def test_oceanbase_schema_editor_splits_foreign_key_ddl():
    """OceanBase schema 编辑器禁用内联外键 DDL，改为拆分执行。"""
    assert DatabaseSchemaEditor.sql_create_column_inline_fk is None


def test_oceanbase_install_config_round_trips_with_mysql_tenant_username():
    """带租户后缀的用户名在安装配置与连接串之间可无损往返。"""
    config = {
        "type": "oceanbase",
        "host": "127.0.0.1",
        "port": 2881,
        "user": "root@test",
        "password": "secret",
        "name": "tenon",
    }

    settings = build_database_settings(config)
    assert settings["ENGINE"] == "Tenon.db_backends.oceanbase"
    assert settings["PORT"] == "2881"

    url = build_database_url("oceanbase", config)
    parsed = parse_database_url(url)
    assert parsed is not None
    assert parsed.type == "oceanbase"
    assert parsed.user == "root@test"
    assert parsed.port == 2881


def test_oceanbase_url_uses_port_2881_by_default():
    """OceanBase 连接串缺省端口为 2881。"""
    parsed = parse_database_url("oceanbase://root%40test:secret@localhost/tenon")

    assert parsed is not None
    assert parsed.port == 2881


def test_oceanbase_install_payload_is_accepted_by_serializer_and_validator():
    """OceanBase 安装配置可通过序列化器校验与连通性校验。"""
    payload = {
        "type": "oceanbase",
        "host": "127.0.0.1",
        "port": 2881,
        "user": "root@test",
        "password": "secret",
        "name": "tenon",
    }

    serializer = DatabaseConfigSerializer(data=payload)
    assert serializer.is_valid(), serializer.errors
    assert validate_database_config(serializer.validated_data) == (True, "")
