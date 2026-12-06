from types import SimpleNamespace

from Tenon.db_backends.oceanbase.features import DatabaseFeatures
from Tenon.db_backends.oceanbase.schema import DatabaseSchemaEditor
from src.apps.install.api.config_manager import build_database_url, parse_database_url
from src.apps.install.api.runtime_config import build_database_settings
from src.apps.install.api.validators import validate_database_config
from src.apps.install.serializers import DatabaseConfigSerializer


def test_oceanbase_backend_accepts_compatible_server_version_and_transactions():
    features = object.__new__(DatabaseFeatures)
    features.connection = SimpleNamespace(mysql_is_mariadb=False)

    assert DatabaseFeatures.__dict__["minimum_database_version"].func(features) == (5, 7, 25)
    assert DatabaseFeatures.__dict__["supports_transactions"].func(features) is True


def test_oceanbase_schema_editor_splits_foreign_key_ddl():
    assert DatabaseSchemaEditor.sql_create_column_inline_fk is None


def test_oceanbase_install_config_round_trips_with_mysql_tenant_username():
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
    parsed = parse_database_url("oceanbase://root%40test:secret@localhost/tenon")

    assert parsed is not None
    assert parsed.port == 2881


def test_oceanbase_install_payload_is_accepted_by_serializer_and_validator():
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
