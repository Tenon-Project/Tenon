"""T03 源策略验收：解析顺序、冲突拒绝、私有包同名与绕过尝试。

pip 中央代理任务单 T03：未登记源、禁用组、规则冲突、私有包同名及
绕过尝试全部拒绝；解析顺序为显式选择 > 清单登记映射 > 目标与包名
规则 > 默认组；主源与附加源不得跨信任域合并。
"""

from __future__ import annotations

from django.test import TestCase

from src.apps.package_proxy.models import (
    AllowedFileOrigin,
    Mirror,
    SourceGroup,
    SourceRule,
)
from src.apps.package_proxy.services import policy
from src.apps.package_proxy.services.policy import (
    PolicyError,
    Target,
    resolve_group_for_package,
    resolve_group_for_url,
)
from src.apps.package_proxy.services.requirements import (
    parse_requirements_text,
)
from src.apps.package_proxy.services import bootstrap as bootstrap_mod


def _make_group(group_id: str, **kwargs) -> SourceGroup:
    """构造启用的源组。"""
    defaults = {
        "name": group_id,
        "index_hosts": [f"https://{group_id}.example"],
        "file_hosts": [f"https://files-{group_id}.example"],
    }
    defaults.update(kwargs)
    return SourceGroup.objects.create(group_id=group_id, **defaults)


def _default_group(group_id: str = "public") -> SourceGroup:
    """构造默认组。"""
    return _make_group(group_id, is_default=True)


class RegisteredMirrorMappingTests(TestCase):
    """清单镜像地址 → 源组映射（第二优先级）。"""

    def test_registered_mirror_resolves(self) -> None:
        """已登记镜像地址解析到所属源组。"""
        group = _default_group()
        Mirror.objects.create(group=group, index_url="https://mirror.example/simple/")
        resolution = resolve_group_for_url("https://mirror.example/simple")
        self.assertEqual(resolution.group.pk, group.pk)
        self.assertEqual(resolution.reason, "registered_mirror")
        # 归一比较容忍尾斜杠与大小写
        Mirror.objects.create(group=group, index_url="https://alt.example/simple")
        alt = resolve_group_for_url("https://alt.example/simple/")
        self.assertEqual(alt.group.pk, group.pk)

    def test_unregistered_source_stops(self) -> None:
        """未登记镜像地址停止安装并提示登记。"""
        _default_group()
        with self.assertRaises(PolicyError) as ctx:
            resolve_group_for_url("https://evil.example/simple")
        self.assertIn("未登记", str(ctx.exception))

    def test_disabled_group_rejected(self) -> None:
        """镜像所属源组禁用时拒绝。"""
        group = _make_group("disabled-group", enabled=False)
        Mirror.objects.create(group=group, index_url="https://mirror.example/simple")
        with self.assertRaises(PolicyError) as ctx:
            resolve_group_for_url("https://mirror.example/simple")
        self.assertIn("禁用", str(ctx.exception))

    def test_mirror_in_two_groups_conflict(self) -> None:
        """同一镜像登记在多个源组视为配置冲突。"""
        group_a = _make_group("group-a")
        group_b = _make_group("group-b")
        Mirror.objects.create(group=group_a, index_url="https://mirror.example/simple")
        Mirror.objects.create(group=group_b, index_url="https://mirror.example/simple")
        with self.assertRaises(PolicyError) as ctx:
            resolve_group_for_url("https://mirror.example/simple")
        self.assertIn("冲突", str(ctx.exception))

    def test_explicit_group_conflict_with_mapping(self) -> None:
        """显式指定与登记映射指向不同组：冲突拒绝（绕过尝试）。"""
        group_a = _make_group("explicit-group")
        group_b = _make_group("mapped-group")
        Mirror.objects.create(group=group_b, index_url="https://mirror.example/simple")
        with self.assertRaises(PolicyError) as ctx:
            resolve_group_for_url(
                "https://mirror.example/simple", explicit_group_id="explicit-group"
            )
        self.assertIn("冲突", str(ctx.exception))

    def test_explicit_group_not_exists(self) -> None:
        """显式指定的源组不存在拒绝。"""
        with self.assertRaises(PolicyError):
            resolve_group_for_url(
                "https://any.example/simple", explicit_group_id="ghost"
            )

    def test_explicit_group_matches_mapping(self) -> None:
        """显式指定与登记映射一致时按显式通过。"""
        group = _make_group("aligned")
        Mirror.objects.create(group=group, index_url="https://mirror.example/simple")
        resolution = resolve_group_for_url(
            "https://mirror.example/simple", explicit_group_id="aligned"
        )
        self.assertEqual(resolution.reason, "explicit")


class PackageRuleTests(TestCase):
    """目标与包名规则 → 默认组兜底（第三/四优先级）。"""

    def test_package_rule_exact(self) -> None:
        """精确包名规则命中。"""
        torch_group = _make_group("torch-group")
        SourceRule.objects.create(
            group=torch_group,
            rule_kind=SourceRule.MATCH_PACKAGE,
            package_pattern="torch",
        )
        resolution = resolve_group_for_package("Torch")  # 归一化后命中
        self.assertEqual(resolution.group.pk, torch_group.pk)
        self.assertEqual(resolution.reason, "rule")

    def test_package_rule_wildcard(self) -> None:
        """前缀通配命中；非前缀不命中。"""
        nvidia_group = _make_group("nvidia-group")
        SourceRule.objects.create(
            group=nvidia_group,
            rule_kind=SourceRule.MATCH_PACKAGE,
            package_pattern="nvidia-*",
        )
        self.assertEqual(resolve_group_for_package("nvidia-cuda-runtime").group.pk, nvidia_group.pk)
        with self.assertRaises(PolicyError):
            # 未命中且无默认组
            resolve_group_for_package("requests")

    def test_target_rule_matching(self) -> None:
        """目标环境规则按字段精确匹配；空字段不限制。"""
        arm_group = _make_group("arm-group")
        SourceRule.objects.create(
            group=arm_group,
            rule_kind=SourceRule.MATCH_TARGET,
            platform="linux",
            architecture="aarch64",
        )
        target = Target(
            platform="linux", architecture="aarch64",
            python_version="3.11", implementation="cp", abi="cp311",
        )
        self.assertEqual(resolve_group_for_package("any-pkg", target).group.pk, arm_group.pk)
        other = Target(
            platform="linux", architecture="x86_64",
            python_version="3.11", implementation="cp", abi="cp311",
        )
        # x86_64 不命中目标规则且无默认组
        with self.assertRaises(PolicyError):
            resolve_group_for_package("any-pkg", other)

    def test_rule_priority_conflict_rejected(self) -> None:
        """同优先级命中多个不同组：冲突拒绝，不降级公共源。"""
        group_a = _make_group("conflict-a")
        group_b = _make_group("conflict-b")
        SourceRule.objects.create(
            group=group_a, rule_kind=SourceRule.MATCH_PACKAGE,
            package_pattern="torch", priority=100,
        )
        SourceRule.objects.create(
            group=group_b, rule_kind=SourceRule.MATCH_PACKAGE,
            package_pattern="torch", priority=100,
        )
        with self.assertRaises(PolicyError) as ctx:
            resolve_group_for_package("torch")
        self.assertIn("冲突", str(ctx.exception))

    def test_priority_order_respected(self) -> None:
        """优先级数值小者胜出，不视为冲突。"""
        group_low = _make_group("low-prio")
        group_high = _make_group("high-prio")
        SourceRule.objects.create(
            group=group_high, rule_kind=SourceRule.MATCH_PACKAGE,
            package_pattern="torch", priority=200,
        )
        SourceRule.objects.create(
            group=group_low, rule_kind=SourceRule.MATCH_PACKAGE,
            package_pattern="torch", priority=100,
        )
        self.assertEqual(resolve_group_for_package("torch").group.pk, group_low.pk)

    def test_default_group_fallback(self) -> None:
        """无规则命中时回落默认组。"""
        default = _default_group()
        resolution = resolve_group_for_package("requests")
        self.assertEqual(resolution.group.pk, default.pk)
        self.assertEqual(resolution.reason, "default_group")

    def test_no_default_group_rejected(self) -> None:
        """无规则且无默认组：明确报错。"""
        with self.assertRaises(PolicyError) as ctx:
            resolve_group_for_package("requests")
        self.assertIn("默认源组", str(ctx.exception))

    def test_disabled_rule_not_considered(self) -> None:
        """禁用规则不参与解析。"""
        disabled_group = _make_group("disabled-rule-group")
        SourceRule.objects.create(
            group=disabled_group, rule_kind=SourceRule.MATCH_PACKAGE,
            package_pattern="torch", enabled=False,
        )
        default = _default_group()
        self.assertEqual(resolve_group_for_package("torch").group.pk, default.pk)


class PrivatePackageShadowingTests(TestCase):
    """私有包同名：不同信任域不混用。"""

    def test_private_mirror_wins_over_public_default(self) -> None:
        """私有组同名包经登记镜像映射优先于公共默认组。"""
        private = _make_group("private-group")
        Mirror.objects.create(group=private, index_url="https://private.example/simple")
        _default_group()
        resolution = resolve_group_for_url("https://private.example/simple")
        self.assertEqual(resolution.group.pk, private.pk)

    def test_main_and_extra_same_group_required(self) -> None:
        """主源与附加源跨信任域：无条件合并被拒绝。"""
        public = _default_group()
        Mirror.objects.create(group=public, index_url="https://mirror.example/simple")
        private = _make_group("private-group")
        Mirror.objects.create(group=private, index_url="https://private.example/simple")
        parsed = parse_requirements_text(
            "--index-url https://mirror.example/simple\n"
            "--extra-index-url https://private.example/simple\n"
            "internal-pkg\n"
        )
        with self.assertRaises(PolicyError) as ctx:
            policy.check_parsed_requirements_scope(parsed)
        self.assertIn("不同信任域", str(ctx.exception))

    def test_same_group_main_extra_allowed(self) -> None:
        """同组主源与附加源正常通过。"""
        group = _default_group()
        Mirror.objects.create(group=group, index_url="https://mirror.example/simple")
        Mirror.objects.create(group=group, index_url="https://extra.example/simple")
        parsed = parse_requirements_text(
            "--index-url https://mirror.example/simple\n"
            "--extra-index-url https://extra.example/simple\n"
            "requests\n"
        )
        resolutions = policy.check_parsed_requirements_scope(parsed)
        self.assertEqual(resolutions["requests"].group.pk, group.pk)


class DirectUrlTests(TestCase):
    """直链改写：登记保留原文件，未登记拒绝。"""

    def test_registered_direct_url_allowed(self) -> None:
        """已登记直链通过范围检查并改写为受控引用。"""
        group = _default_group()
        url = "https://internal.example/wheels/pkg-1.0-py3-none-any.whl"
        AllowedFileOrigin.objects.create(group=group, url=url)
        parsed = parse_requirements_text(f"pkg @ {url}\n")
        resolutions = policy.check_parsed_requirements_scope(parsed)
        self.assertIn("pkg", resolutions)
        lines = policy.rewrite_direct_urls(parsed)
        self.assertEqual(lines, (f"pkg @ <origin:{url}>",))

    def test_unregistered_direct_url_rejected(self) -> None:
        """未登记直链停止安装。"""
        _default_group()
        parsed = parse_requirements_text(
            "pkg @ https://evil.example/pkg-1.0-py3-none-any.whl\n"
        )
        with self.assertRaises(PolicyError) as ctx:
            policy.check_parsed_requirements_scope(parsed)
        self.assertIn("登记", str(ctx.exception))

    def test_disabled_origin_rejected(self) -> None:
        """禁用的已登记直链等同未登记。"""
        group = _default_group()
        url = "https://internal.example/wheels/pkg-1.0-py3-none-any.whl"
        AllowedFileOrigin.objects.create(group=group, url=url, enabled=False)
        parsed = parse_requirements_text(f"pkg @ {url}\n")
        with self.assertRaises(PolicyError):
            policy.check_parsed_requirements_scope(parsed)


class RemoteFindLinksTests(TestCase):
    """远程 find-links 视同镜像：必须登记。"""

    def test_unregistered_remote_find_links_rejected(self) -> None:
        """未登记的远程 find-links 拒绝。"""
        _default_group()
        parsed = parse_requirements_text(
            "--find-links https://fl.example/wheels\nrequests\n"
        )
        with self.assertRaises(PolicyError):
            policy.check_parsed_requirements_scope(parsed)

    def test_registered_remote_find_links_allowed(self) -> None:
        """已登记的远程 find-links 通过。"""
        group = _default_group()
        Mirror.objects.create(group=group, index_url="https://fl.example/wheels")
        parsed = parse_requirements_text(
            "--find-links https://fl.example/wheels\nrequests\n"
        )
        policy.check_parsed_requirements_scope(parsed)


class BootstrapCompatibilityTests(TestCase):
    """公共组引导与策略兼容。"""

    def test_bootstrap_then_unregistered_still_rejected(self) -> None:
        """引导只建公共组；未登记镜像仍拒绝（不静默放行到公共组）。"""
        bootstrap_mod.bootstrap_public_group()
        with self.assertRaises(PolicyError):
            resolve_group_for_url("https://evil.example/simple")
