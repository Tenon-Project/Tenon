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
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _mentions_bounded_count_param(node) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value in BOUNDED_COUNT_PARAMS
    if isinstance(node, ast.Name):
        return node.id in BOUNDED_COUNT_PARAMS
    if isinstance(node, ast.Attribute):
        return node.attr in BOUNDED_COUNT_PARAMS
    return any(_mentions_bounded_count_param(child) for child in ast.iter_child_nodes(node))


def _has_maximum(call: ast.Call) -> bool:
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
    def test_runtime_page_size_parser_clamps_to_default_maximum(self):
        self.assertEqual(
            parse_positive_int("1000000", 20, maximum=DEFAULT_MAX_PAGE_SIZE),
            DEFAULT_MAX_PAGE_SIZE,
        )

    def test_query_serializers_reject_oversized_page_sizes(self):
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
