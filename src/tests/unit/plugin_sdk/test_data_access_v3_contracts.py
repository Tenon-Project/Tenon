"""插件 SDK v3 数据访问契约与动态属性防护测试。"""
import ast
from pathlib import Path
import json

import pytest

from src.plugin_sdk.cache_namespace import CacheClient, CacheKey
from src.plugin_sdk.data import CreateRecord, DataFilter, DataPredicate, DataQuery, RelationPath
from src.plugin_sdk.errors import PluginNotFoundError, PluginQuotaError, PluginUnavailableError
from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.system.users import UsersClient
from src.plugin_sdk.testing import FakeHost


class Gateway:
    """记录系统服务调用的测试网关替身。"""

    def __init__(self):
        """初始化调用记录列表。"""
        self.calls = []

    def call_system(self, service, operation, request):
        """记录系统服务调用并返回空用户列表。"""
        self.calls.append((service, operation, request))
        return {"users": []}


def test_users_client_exposes_only_fixed_operation():
    """UsersClient 只暴露固定的 summaries.read 操作。"""
    gateway = Gateway()
    client = UsersClient(gateway)

    result = client.get_summaries(user_ids=(1, 2))

    assert result.users == ()
    assert gateway.calls[0][0:2] == ("users", "summaries.read")


def test_data_query_accepts_a_runtime_selected_declared_relation_path():
    """DataQuery 接受运行时选定的已声明关联路径。"""
    query = DataQuery(filters=(DataFilter("status", "eq", "ready"),))

    assert query.filters[0].field == "status"
    relation_name = "images"
    assert RelationPath(relation_name).segments == ("images",)


def _declared_data_access_source_paths(project_root: Path) -> tuple[Path, ...]:
    """返回受动态属性防护约束的数据访问源码路径集合。"""
    src_root = project_root / "src"
    fixed_paths = (
        src_root / "plugin_sdk" / "data.py",
        src_root / "plugin_sdk" / "cache_namespace.py",
        src_root / "plugin_sdk" / "context.py",
        src_root / "apps" / "plugin" / "core" / "data_contracts.py",
        src_root / "apps" / "plugin" / "core" / "manifest_v2.py",
        src_root / "apps" / "plugin" / "core" / "data_repository.py",
        src_root / "apps" / "plugin" / "core" / "plugin_data.py",
        src_root / "apps" / "plugin" / "core" / "plugin_cache.py",
        src_root / "apps" / "plugin" / "core" / "data_transactions.py",
        src_root / "apps" / "plugin" / "core" / "sdk_adapter.py",
        src_root / "apps" / "plugin" / "core" / "capabilities.py",
    )
    system_paths = tuple(sorted((src_root / "plugin_sdk" / "system").rglob("*.py")))
    plugin_service_paths = tuple(sorted((src_root / "apps" / "core" / "plugin_services").rglob("*.py")))
    return fixed_paths + system_paths + plugin_service_paths


def _dynamic_attribute_violations(source_path: Path) -> list[str]:
    """静态扫描源码中的动态属性访问违规项。"""
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    builtin_calls = frozenset({"getattr", "setattr", "hasattr"})
    magic_methods = frozenset({"__getattr__", "__setattr__", "__getattribute__"})
    builtin_module_names = {"builtins"}
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for imported in node.names:
                if imported.name == "builtins":
                    builtin_module_names.add(imported.asname or imported.name)
        if isinstance(node, ast.ImportFrom) and node.module == "builtins":
            for imported in node.names:
                if imported.name in builtin_calls:
                    violations.append(f"{source_path}:{node.lineno}: 导入了 builtins.{imported.name} 别名")

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in magic_methods:
            violations.append(f"{source_path}:{node.lineno}: 定义了 {node.name}")
        if isinstance(node, ast.ClassDef):
            for statement in node.body:
                assigned_names = []
                if isinstance(statement, ast.Assign):
                    assigned_names = [target.id for target in statement.targets if isinstance(target, ast.Name)]
                elif isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
                    assigned_names = [statement.target.id]
                for name in assigned_names:
                    if name in magic_methods:
                        violations.append(f"{source_path}:{statement.lineno}: 定义了 {name}")
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id in builtin_calls:
            violations.append(f"{source_path}:{node.lineno}: 调用了 {node.func.id}")
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in builtin_module_names
            and node.func.attr in builtin_calls
        ):
            violations.append(f"{source_path}:{node.lineno}: 调用了 builtins.{node.func.attr}")
        if isinstance(node.func, ast.Attribute) and node.func.attr in magic_methods:
            violations.append(f"{source_path}:{node.lineno}: 调用了 {node.func.attr}")
    return violations


def test_declared_data_access_does_not_use_dynamic_attribute_access():
    """已声明数据访问路径不使用 getattr/setattr/hasattr 等动态访问。"""
    project_root = Path(__file__).resolve().parents[4]
    violations = [
        violation
        for source_path in _declared_data_access_source_paths(project_root)
        for violation in _dynamic_attribute_violations(source_path)
    ]

    assert violations == []


def test_dynamic_attribute_guard_covers_the_complete_declared_data_api_surface():
    """防护范围覆盖全部已声明数据 API 源码面。"""
    project_root = Path(__file__).resolve().parents[4]
    guarded_paths = set(_declared_data_access_source_paths(project_root))
    src_root = project_root / "src"
    expected_paths = {
        src_root / "apps" / "plugin" / "core" / "capabilities.py",
        *((src_root / "plugin_sdk" / "system").rglob("*.py")),
        *((src_root / "apps" / "core" / "plugin_services").rglob("*.py")),
    }

    assert expected_paths <= guarded_paths


def test_dynamic_attribute_guard_reports_each_forbidden_call_and_definition(tmp_path):
    """守卫逐条报告每个被禁的调用、定义与导入别名。"""
    source_path = tmp_path / "forbidden_dynamic_access.py"
    source_path.write_text(
        "getattr(target, 'field')\n"
        "setattr(target, 'field', 'value')\n"
        "hasattr(target, 'field')\n"
        "\n"
        "class Forbidden:\n"
        "    def __getattr__(self, name):\n"
        "        return name\n"
        "\n"
        "    def __setattr__(self, name, value):\n"
        "        return None\n"
        "\n"
        "    def __getattribute__(self, name):\n"
        "        return name\n"
        "\n"
        "target.__getattr__('field')\n"
        "target.__setattr__('field', 'value')\n"
        "target.__getattribute__('field')\n"
        "\n"
        "class AssignedForbidden:\n"
        "    __getattr__ = lambda self, name: name\n"
        "    __setattr__ = object.__setattr__\n"
        "    __getattribute__ = object.__getattribute__\n"
        "\n"
        "import builtins as builtin_module\n"
        "builtin_module.getattr(target, 'field')\n"
        "from builtins import setattr as aliased_setattr\n",
        encoding="utf-8",
    )

    violations = set(_dynamic_attribute_violations(source_path))

    assert violations == {
        f"{source_path}:1: 调用了 getattr",
        f"{source_path}:2: 调用了 setattr",
        f"{source_path}:3: 调用了 hasattr",
        f"{source_path}:6: 定义了 __getattr__",
        f"{source_path}:9: 定义了 __setattr__",
        f"{source_path}:12: 定义了 __getattribute__",
        f"{source_path}:15: 调用了 __getattr__",
        f"{source_path}:16: 调用了 __setattr__",
        f"{source_path}:17: 调用了 __getattribute__",
        f"{source_path}:20: 定义了 __getattr__",
        f"{source_path}:21: 定义了 __setattr__",
        f"{source_path}:22: 定义了 __getattribute__",
        f"{source_path}:25: 调用了 builtins.getattr",
        f"{source_path}:26: 导入了 builtins.setattr 别名",
    }


def test_fake_request_body_matches_json_http_payload():
    """FakeHost 请求体与 JSON HTTP 载荷一致。"""
    request = FakeHost().request(method="POST", data={"name": "example", "count": 1})

    assert json.loads(request.body.decode("utf-8")) == {"name": "example", "count": 1}


def test_boolean_predicate_is_explicit_and_frozen():
    """布尔谓词显式携带操作符与子条件。"""
    predicate = DataPredicate.any_of(
        DataFilter("status", "eq", "queued"),
        DataFilter("status", "eq", "running"),
    )

    assert predicate.operator == "or"
    assert len(predicate.children) == 2


def test_plugin_data_inputs_copy_and_freeze_mapping_values():
    """数据输入拷贝并冻结映射值，防外部篡改。"""
    values = {"status": "queued"}
    record = CreateRecord(values)
    values["status"] = "tampered"

    assert record.values == {"status": "queued"}
    with pytest.raises(TypeError):
        record.values["status"] = "running"


def test_declared_data_and_cache_dtos_reject_attribute_reassignment():
    """数据与缓存 DTO 冻结属性，重新赋值抛 AttributeError。"""
    data_filter = DataFilter("status", "eq", "queued")
    query = DataQuery(filters=(data_filter,))
    record = CreateRecord({"status": "queued"})
    key = CacheKey({"user_id": 7})

    with pytest.raises(AttributeError):
        data_filter.field = "other"
    with pytest.raises(AttributeError):
        query.page = 2
    with pytest.raises(AttributeError):
        record.values = {}
    with pytest.raises(AttributeError):
        key.fields = {}


def test_declared_data_dto_equality_is_limited_to_its_own_type():
    """DTO 相等性仅在同类型实例间成立。"""
    data_filter = DataFilter("status", "eq", "queued")

    assert data_filter == DataFilter("status", "eq", "queued")
    assert data_filter != ("status", "eq", "queued")


def test_namedtuple_helpers_reuse_declared_dto_validation_and_freezing():
    """_make/_replace 复用 DTO 的校验与冻结语义。"""
    source_values = {"status": "queued"}
    record = CreateRecord._make((source_values,))
    source_values["status"] = "tampered"
    replaced = record._replace(values={"status": "running"})
    key = CacheKey._make(({"user_id": 7},))

    assert record.values == {"status": "queued"}
    assert replaced.values == {"status": "running"}
    with pytest.raises(TypeError):
        key.fields["user_id"] = 8
    with pytest.raises(ValueError):
        CacheKey._make(({},))
    with pytest.raises(ValueError):
        DataFilter._make(("status__icontains", "eq", "queued"))
    with pytest.raises(ValueError):
        record._replace(unknown="value")


def test_cache_client_uses_logical_namespace_and_typed_key_only():
    """CacheClient 只接受逻辑命名空间与类型化键，TTL 必须为正。"""
    class CacheGateway:
        """记录调用轨迹的缓存网关桩。"""

        def __init__(self):
            """初始化空调用记录列表。"""
            self.calls = []

        def call_cache(self, namespace, operation, request):
            """记录命名空间、操作与请求并返回成功。"""
            self.calls.append((namespace, operation, request))
            return True

    gateway = CacheGateway()
    namespace = CacheClient(gateway).namespace("challenge")
    namespace.add(key=CacheKey({"user_id": 7}), value="code", ttl_seconds=60)

    assert gateway.calls[0][0:2] == ("challenge", "add")
    assert gateway.calls[0][2].key.fields == {"user_id": 7}
    with pytest.raises(ValueError, match="TTL"):
        namespace.set(key=CacheKey({"user_id": 7}), value="code", ttl_seconds=0)


def test_created_flag_distinguishes_new_create_from_idempotent_replay():
    """created 标志区分新建与幂等重放。"""
    host = FakeHost(plugin_id="test-plugin").declare_model(
        "WorkItem",
        fields={"id": "uuid", "name": "str", "idempotency_key": "str", "version": "int"},
        operations=("create",),
        readable_fields=("name", "idempotency_key"),
        writable_fields=("name",),
        idempotency_field="idempotency_key",
    )
    with bind_context(host.context()):
        repository = host.context().data.repository("WorkItem")
        first = repository.create(CreateRecord({"name": "first"}), idempotency_key="item-1")
        replayed = repository.create(CreateRecord({"name": "first"}), idempotency_key="item-1")

    assert first.created is True
    assert replayed.created is False
    assert replayed.key == first.key


@pytest.mark.parametrize(
    ("error_type", "code"),
    (
        (PluginNotFoundError, "PLUGIN_NOT_FOUND"),
        (PluginQuotaError, "PLUGIN_QUOTA_EXCEEDED"),
        (PluginUnavailableError, "PLUGIN_UNAVAILABLE"),
    ),
)
def test_stable_sdk_errors_include_safe_request_identifier(error_type, code):
    """稳定 SDK 错误携带安全的请求标识与错误码。"""
    error = error_type(request_id="req-1")

    assert error.to_dict()["code"] == code
    assert error.to_dict()["request_id"] == "req-1"
