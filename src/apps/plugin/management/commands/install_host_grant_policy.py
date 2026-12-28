"""独立宿主管理员授权配置的检查、显式导入及发布准备核验。"""
import json
import os
import stat

from django.core.management.base import BaseCommand, CommandError

from src.apps.plugin.core.dedicated_queue import DEDICATED_LANES
from src.apps.plugin.core.host_grant_policy import (
    MAX_POLICY_BYTES, InvalidHostPolicy, apply_policy, assert_policy_installed, parse_host_grants,
)


def read_reviewed_policy(path):
    """要求本地受保护的普通文件，并对实际读到的字节验证摘要。"""
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        effective_uid = os.geteuid()
    except AttributeError as exc:
        raise CommandError("Protected host policy file requires a POSIX host") from exc
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, effective_uid}
                or info.st_mode & 0o022 or info.st_nlink != 1
                or not 0 < info.st_size <= MAX_POLICY_BYTES):
            raise CommandError("Unsafe host policy file")
        with os.fdopen(os.dup(fd), "rb") as source:
            return source.read(MAX_POLICY_BYTES + 1)
    finally:
        os.close(fd)


class Command(BaseCommand):
    """install_host_grant_policy 管理命令：检查、导入授权配置或核验安装收据。"""

    help = "检查或显式导入经宿主操作员审查的授权配置，或核验安装收据"
    requires_system_checks = []

    def add_arguments(self, parser):
        """声明命令参数：三种互斥模式与摘要、策略文件、安装身份选项。"""
        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument("--check", action="store_true")
        mode.add_argument("--apply", action="store_true")
        mode.add_argument("--assert-installed", action="store_true")
        parser.add_argument("--policy-file")
        parser.add_argument("--installation-id")
        parser.add_argument("--expected-policy-sha256", required=True)
        parser.add_argument("--expected-release-sha256", required=True)

    def handle(self, *args, **options):
        """按所选模式执行核验、显式导入或收据断言，并输出 JSON 结果。"""
        checked = dict(expected_policy_sha256=options["expected_policy_sha256"],
                       expected_release_sha256=options["expected_release_sha256"])
        try:
            if options["assert_installed"]:
                if not options["installation_id"] or options["policy_file"]:
                    raise CommandError("Receipt assertion requires installation identity and no policy file")
                assert_policy_installed(installation_id=options["installation_id"], **checked)
                result = {"installed": True}
            else:
                if not options["policy_file"] or options["installation_id"]:
                    raise CommandError("Policy check/apply requires a reviewed policy file")
                raw = read_reviewed_policy(options["policy_file"])
                policy = parse_host_grants(raw, reserved_queues=DEDICATED_LANES, **checked)
                result = {"installation_id": policy.installation_id, "policy_sha256": policy.policy_sha256,
                          "release_sha256": policy.release_sha256, "grants": len(policy.grants)}
                if options["apply"]:
                    imported = apply_policy(raw, **checked)
                    result.update(applied=imported.applied, created_grants=imported.created_grants)
            self.stdout.write(json.dumps(result, sort_keys=True))
        except (InvalidHostPolicy, OSError) as exc:
            raise CommandError(str(exc)) from exc
