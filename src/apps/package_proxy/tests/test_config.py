"""T02 配置域验收：模块注册、模型约束与默认组初始化。

pip 中央代理任务单 T02 验收要求：覆盖重复初始化、并发默认组、
更新回滚、未知字段及禁用后不可分配。隔离库运行 B2。
"""

from __future__ import annotations

import uuid

from django.db import IntegrityError, transaction
from django.test import TestCase

from src.apps.package_proxy.models import (
    AllowedFileOrigin,
    CachePolicy,
    Mirror,
    SourceGroup,
    SourceRule,
)
from src.apps.package_proxy.utils import crypto


def _make_group(group_id: str = "public", **kwargs) -> SourceGroup:
    """构造一个启用的源组测试实体。"""
    defaults = {
        "name": "公共源",
        "index_hosts": ["https://pypi.example"],
        "file_hosts": ["https://files.example"],
    }
    defaults.update(kwargs)
    return SourceGroup.objects.create(group_id=group_id, **defaults)


class SourceGroupModelTests(TestCase):
    """SourceGroup 约束与默认组语义。"""

    def test_group_id_unique(self) -> None:
        """group_id 全局唯一。"""
        _make_group("public")
        with self.assertRaises(IntegrityError):
            SourceGroup.objects.create(
                group_id="public", name="重复", index_hosts=[], file_hosts=[]
            )

    def test_group_id_length_limit(self) -> None:
        """group_id 超 64 字符被模型校验拒绝（SQLite 不强制 varchar 长度）。"""
        group = SourceGroup(
            group_id="x" * 65, name="超长", index_hosts=[], file_hosts=[]
        )
        from django.core.exceptions import ValidationError

        with self.assertRaises(ValidationError) as ctx:
            group.full_clean()
        self.assertIn("group_id", ctx.exception.message_dict)

    def test_policy_revision_increments(self) -> None:
        """bump_policy_revision 使用数据库表达式递增，不读旧值。"""
        group = _make_group("public")
        group.save()
        group.bump_policy_revision()
        group.save()
        group.refresh_from_db()
        self.assertEqual(group.policy_revision, 2)


class MirrorModelTests(TestCase):
    """Mirror 组内唯一与凭证只存密文。"""

    def test_mirror_unique_within_group(self) -> None:
        """同组内镜像地址唯一；不同组可登记相同地址。"""
        group_a = _make_group("group-a")
        group_b = _make_group("group-b")
        Mirror.objects.create(group=group_a, index_url="https://mirror.example/simple")
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                Mirror.objects.create(group=group_a, index_url="https://mirror.example/simple")
        # 不同组允许
        Mirror.objects.create(group=group_b, index_url="https://mirror.example/simple")

    def test_mirror_credential_roundtrip(self) -> None:
        """凭证加解密往返一致，且密文不含明文片段。"""
        ciphertext = crypto.encrypt_mirror_credentials("uploader", "s3cr3t-token")
        self.assertTrue(ciphertext.startswith("enc:v2:"))
        self.assertNotIn("s3cr3t-token", ciphertext)
        username, secret = crypto.decrypt_mirror_credentials(ciphertext)
        self.assertEqual((username, secret), ("uploader", "s3cr3t-token"))

    def test_mirror_credential_empty(self) -> None:
        """空凭证加密为空串、解密回空二元组。"""
        self.assertEqual(crypto.encrypt_mirror_credentials("", ""), "")
        self.assertEqual(crypto.decrypt_mirror_credentials(""), ("", ""))

    def test_mirror_credential_corrupt(self) -> None:
        """损坏密文解密显式报错，不静默。"""
        with self.assertRaises(ValueError):
            crypto.decrypt_mirror_credentials("enc:v2:garbage")


class SourceRuleModelTests(TestCase):
    """SourceRule 唯一约束与规则类型。"""

    def test_rule_unique_within_group(self) -> None:
        """同组同类型同模式唯一；跨组相同模式允许。"""
        group_a = _make_group("group-a")
        group_b = _make_group("group-b")
        SourceRule.objects.create(
            group=group_a, rule_kind=SourceRule.MATCH_PACKAGE, package_pattern="torch"
        )
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                SourceRule.objects.create(
                    group=group_a, rule_kind=SourceRule.MATCH_PACKAGE, package_pattern="torch"
                )
        SourceRule.objects.create(
            group=group_b, rule_kind=SourceRule.MATCH_PACKAGE, package_pattern="torch"
        )


class AllowedFileOriginModelTests(TestCase):
    """AllowedFileOrigin 组内直链唯一。"""

    def test_origin_unique_within_group(self) -> None:
        """同组直链地址唯一。"""
        group = _make_group("group")
        url = "https://internal.example/wheels/pkg-1.0-py3-none-any.whl"
        AllowedFileOrigin.objects.create(group=group, url=url)
        with self.assertRaises(IntegrityError):
            AllowedFileOrigin.objects.create(group=group, url=url)


class CachePolicyModelTests(TestCase):
    """CachePolicy 单行语义。"""

    def test_policy_singleton_load(self) -> None:
        """load 惰性创建且幂等，全局单行。"""
        first = CachePolicy.load()
        second = CachePolicy.load()
        self.assertEqual(first.id, 1)
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(CachePolicy.objects.count(), 1)

    def test_policy_defaults(self) -> None:
        """默认值符合「已确定范围」的清理与降级约定。"""
        policy = CachePolicy.load()
        self.assertTrue(policy.lru_eviction_enabled)
        self.assertTrue(policy.preheat_evictable)
        self.assertTrue(policy.online_fallback_on_full)


class DefaultGroupBootstrapTests(TestCase):
    """安装向导公共组初始化：重复初始化幂等与并发默认组。"""

    def test_repeated_bootstrap_idempotent(self) -> None:
        """重复执行公共组初始化不重复建组、不重复建镜像。"""
        from src.apps.package_proxy.services.bootstrap import bootstrap_public_group

        bootstrap_public_group()
        bootstrap_public_group()
        self.assertEqual(SourceGroup.objects.filter(group_id="public").count(), 1)
        public = SourceGroup.objects.get(group_id="public")
        self.assertEqual(public.mirrors.count(), 1)

    def test_default_group_single_per_bootstrap(self) -> None:
        """is_default 默认组标记唯一：并发/重复初始化下不出现两个默认组。"""
        from src.apps.package_proxy.services.bootstrap import bootstrap_public_group

        bootstrap_public_group()
        # 人为再建一个默认组应被数据库拒绝（唯一约束保护并发）
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                SourceGroup.objects.create(
                    group_id="rogue-default",
                    name="越权默认组",
                    is_default=True,
                    index_hosts=[],
                    file_hosts=[],
                )

    def test_disabled_group_not_assignable(self) -> None:
        """禁用组不可被规则分配：禁用后的规则写入被服务层拒绝。"""
        from src.apps.package_proxy.services.bootstrap import bootstrap_public_group

        bootstrap_public_group()
        group = SourceGroup.objects.get(group_id="public")
        group.enabled = False
        group.save()
        # 建一个仍启用的组供对照
        other = _make_group("other-enabled")
        from src.apps.package_proxy.services.policy import ensure_rule_assignable

        with self.assertRaises(ValueError):
            ensure_rule_assignable(SourceRule(group=group, rule_kind=SourceRule.MATCH_PACKAGE, package_pattern="torch"))
        # 启用组不受影响
        ensure_rule_assignable(
            SourceRule(group=other, rule_kind=SourceRule.MATCH_PACKAGE, package_pattern="torch")
        )


class GroupUpdateRollbackTests(TestCase):
    """配置写入的更新回滚：任一约束失败整组不落库。"""

    def test_group_with_invalid_mirror_rolls_back(self) -> None:
        """组内镜像写入失败时，组的创建一并回滚。"""
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                group = SourceGroup.objects.create(
                    group_id="rollback-demo",
                    name="回滚演示",
                    index_hosts=[],
                    file_hosts=[],
                )
                Mirror.objects.create(group=group, index_url="https://m1.example/simple")
                # 第二个同地址镜像触发唯一约束 → 整个事务回滚
                Mirror.objects.create(group=group, index_url="https://m1.example/simple")
        self.assertFalse(SourceGroup.objects.filter(group_id="rollback-demo").exists())


class ManifestRegistrationTests(TestCase):
    """模块经本地 manifest 声明注册，未在全局手写路由。"""

    def test_manifest_declares_url_prefix(self) -> None:
        """manifest 声明的前缀与任务单约定一致。"""
        from src.apps.package_proxy.manifest import MODULE_MANIFEST

        self.assertEqual(MODULE_MANIFEST.url_prefix, "api/package-proxy/")
        self.assertEqual(MODULE_MANIFEST.urls_module, "src.apps.package_proxy.urls")
        self.assertTrue(MODULE_MANIFEST.permissions)
        self.assertEqual(MODULE_MANIFEST.module_id, "package_proxy")

    def test_manifest_registered_in_default_registry(self) -> None:
        """manifest 已接入 core 聚合链：路由/权限种子/审计真正生效。"""
        from src.apps.core.modules.loader import (
            _MANIFESTS_BY_PATH,
            load_manifest,
        )
        from src.apps.core.modules.registry import default_module_registry

        path = "src.apps.package_proxy.manifest.MODULE_MANIFEST"
        self.assertIn(path, _MANIFESTS_BY_PATH)
        manifest = load_manifest(path)
        self.assertEqual(manifest.module_id, "package_proxy")
        registered = {
            m.module_id for m in default_module_registry.manifests
        }
        self.assertIn("package_proxy", registered)

    def test_multiple_target_rules_per_group_allowed(self) -> None:
        """同组允许按不同目标环境登记多条 MATCH_TARGET 规则。"""
        group = _make_group("multi-target")
        SourceRule.objects.create(
            group=group, rule_kind=SourceRule.MATCH_TARGET,
            platform="linux", architecture="aarch64",
        )
        SourceRule.objects.create(
            group=group, rule_kind=SourceRule.MATCH_TARGET,
            platform="linux", architecture="x86_64",
        )
        self.assertEqual(
            SourceRule.objects.filter(group=group, rule_kind=SourceRule.MATCH_TARGET).count(), 2
        )

    def test_no_global_hardcoded_routes(self) -> None:
        """Tenon/urls.py 不手写本模块路由（聚合来自 manifest）。"""
        import Tenon.urls as project_urls

        raw = open(project_urls.__file__, encoding="utf-8").read()
        self.assertNotIn("package_proxy", raw)


class UnknownFieldDisciplineTests(TestCase):
    """类型化纪律：模型字段固定，未知字段经 ORM 写入被拒绝。"""

    def test_unknown_kwarg_rejected(self) -> None:
        """向模型构造传入未声明字段显式报 TypeError。"""
        with self.assertRaises(TypeError):
            SourceGroup.objects.create(
                group_id="unknown-field-demo",
                name="未知字段",
                index_hosts=[],
                file_hosts=[],
                upstream_secret="不属于模型的字段",  # type: ignore[call-arg]
            )
