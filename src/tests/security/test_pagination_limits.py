"""分页上限约束测试：运行时解析器与各查询序列化器必须封顶 pageSize。"""

import ast
from pathlib import Path

from django.test import SimpleTestCase

from src.apps.audit.serializers import AuditLogQuerySerializer
from src.apps.group.commandExecution.serializers import ExecuteListQuerySerializer
from src.apps.group.drift.serializers import (
    FindingListQuerySerializer,
    ProfileListQuerySerializer,
    RunListQuerySerializer,
)
from src.apps.group.file_send.serializers import DistributionTaskListQuerySerializer
from src.apps.group.group_task.serializers import GroupTaskListQuerySerializer
from src.apps.group.manager.serializers import GroupListQuerySerializer
from src.apps.group.playbook.serializers import PlaybookListQuerySerializer, TemplateListQuerySerializer
from src.apps.message.serializers import MessageListQuerySerializer
from src.apps.node_manager.serializers import NodeEventsQuerySerializer
from src.apps.permission_manager.serializers import PermissionGroupListQuerySerializer
from src.apps.plugin.serializers import (
    PluginDistributionTasksQuerySerializer,
    PluginGroupsQuerySerializer,
    PluginNodeEventsQuerySerializer,
)
from src.util.drf_serializers import PaginationQuerySerializer
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, parse_positive_int


PROJECT_ROOT = Path(__file__).resolve().parents[3]
BOUNDED_COUNT_PARAMS = {"pageSize", "limit", "show_count", "max_lines"}


def _call_name(node):
    """取出调用表达式的可读名称，非名称形式返回空串。"""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _mentions_bounded_count_param(node) -> bool:
    """递归判断子树是否涉及受上限约束的计数字段。"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value in BOUNDED_COUNT_PARAMS
    if isinstance(node, ast.Name):
        return node.id in BOUNDED_COUNT_PARAMS
    if isinstance(node, ast.Attribute):
        return node.attr in BOUNDED_COUNT_PARAMS
    return any(_mentions_bounded_count_param(child) for child in ast.iter_child_nodes(node))


def _has_maximum(call: ast.Call) -> bool:
    """判断调用是否显式传入了非空的 maximum 参数。"""
    if len(call.args) >= 3:
        return True
    for keyword in call.keywords:
        if keyword.arg != "maximum":
            continue
        if isinstance(keyword.value, ast.Constant):
            return keyword.value.value is not None
        return True
    return False


class PaginationLimitTests(SimpleTestCase):
    """分页与计数上限的运行时行为与静态源码约束。"""

    def test_runtime_page_size_parser_clamps_to_default_maximum(self):
        """正整数解析器把超限取值夹到默认上限。"""
        self.assertEqual(
            parse_positive_int("1000000", 20, maximum=DEFAULT_MAX_PAGE_SIZE),
            DEFAULT_MAX_PAGE_SIZE,
        )

    def test_query_serializers_reject_oversized_page_sizes(self):
        """各列表查询序列化器拒绝超过上限的 pageSize。"""
        oversized_cases = [
            (PaginationQuerySerializer, "pageSize", {}),
            (MessageListQuerySerializer, "pageSize", {}),
            (AuditLogQuerySerializer, "pageSize", {}),
            (PermissionGroupListQuerySerializer, "pageSize", {}),
            (ExecuteListQuerySerializer, "pageSize", {}),
            (GroupListQuerySerializer, "pageSize", {}),
            (DistributionTaskListQuerySerializer, "pageSize", {}),
            (GroupTaskListQuerySerializer, "pageSize", {}),
            (NodeEventsQuerySerializer, "pageSize", {}),
            (PluginNodeEventsQuerySerializer, "pageSize", {"node_uuid": "node-1"}),
            (PluginGroupsQuerySerializer, "pageSize", {}),
            (PluginDistributionTasksQuerySerializer, "pageSize", {}),
            (TemplateListQuerySerializer, "pageSize", {}),
            (PlaybookListQuerySerializer, "pageSize", {}),
            (ProfileListQuerySerializer, "pageSize", {}),
            (RunListQuerySerializer, "pageSize", {}),
            (
                FindingListQuerySerializer,
                "pageSize",
                {"run_uuid": "11111111-1111-1111-1111-111111111111"},
            ),
        ]

        for serializer_class, field, base_payload in oversized_cases:
            with self.subTest(serializer=serializer_class.__name__, field=field):
                payload = {"page": 1, **base_payload, field: DEFAULT_MAX_PAGE_SIZE + 1}
                serializer = serializer_class(data=payload)

                self.assertFalse(serializer.is_valid(), serializer_class.__name__)
                self.assertIn(field, serializer.errors)

    def test_runtime_count_parsers_pass_explicit_maximum(self):
        """静态扫描全仓，计数解析调用必须显式传入 maximum。"""
        offenders = []
        for base in (PROJECT_ROOT / "src" / "apps", PROJECT_ROOT / "src" / "plugins"):
            for path in base.rglob("*.py"):
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    if _call_name(node.func) not in {"parse_positive_int", "_parse_positive_int"}:
                        continue
                    first_arg = node.args[0] if node.args else None
                    if first_arg is None or not _mentions_bounded_count_param(first_arg):
                        continue
                    if not _has_maximum(node):
                        offenders.append(f"{path.relative_to(PROJECT_ROOT)}:{node.lineno}")

        self.assertEqual(offenders, [])

    def test_legacy_page_size_query_parameter_is_not_exposed(self):
        """遗留的 page_size 查询参数不得再出现在源码中。"""
        offenders = []
        patterns = (
            "page_size = serializers.",
            ".get(\"page_size\"",
            ".get('page_size'",
            "GET.get(\"page_size\"",
            "GET.get('page_size'",
            "query_params.get(\"page_size\"",
            "query_params.get('page_size'",
        )
        for base in (PROJECT_ROOT / "src" / "apps", PROJECT_ROOT / "src" / "plugins", PROJECT_ROOT / "src" / "util"):
            for path in base.rglob("*.py"):
                if "__pycache__" in path.parts:
                    continue
                text = path.read_text(encoding="utf-8")
                for pattern in patterns:
                    if pattern in text:
                        offenders.append(f"{path.relative_to(PROJECT_ROOT)} contains {pattern}")
        self.assertEqual(offenders, [])
