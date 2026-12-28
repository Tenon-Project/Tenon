"""宿主操作员政策的真实迁移模型/CLI/事务合同；不使用任何领域插件。"""
import copy
import hashlib
import json
from uuid import uuid4

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError

from src.apps.plugin.core.host_grant_policy import InvalidHostPolicy, apply_policy, assert_policy_installed, parse_host_grants
from src.apps.plugin.core.dedicated_queue import DEDICATED_LANES
from src.apps.plugin.models import (PluginHostGrantInstallation, PluginDedicatedQueueGrant,
                                  PluginSourceMutationGrant, PluginRouteExecutionGrant, PluginRuntimePackageGrant)

RELEASE = "a" * 64
OWNER = "fixture-owner"
MODELS = (PluginHostGrantInstallation, PluginDedicatedQueueGrant, PluginSourceMutationGrant,
          PluginRouteExecutionGrant, PluginRuntimePackageGrant)

def policy():
    """构造一份覆盖四类授权且身份合法的基础策略字典。"""
    return {"schema": 1, "installation_id": str(uuid4()), "release_sha256": RELEASE,
            "grants": {"queue": [{"owner_plugin_id":OWNER,"kind":"worker",
                                 "queue":sorted(DEDICATED_LANES)[0],"task_type":"fixture.task","job_id":""}],
                       "source":[{"owner_plugin_id": OWNER,"operation":"edit_text"}],
                       "route":[{"owner_plugin_id":OWNER,"route_path":"jobs/<uuid:job>/export","permission":"plugin.fixture-owner.job.read"}],
                       "package":[{"owner_plugin_id":OWNER}]}}

def encoded(value):
    """将策略字典序列化为字节并返回匹配的期望摘要参数。"""
    raw = json.dumps(value, sort_keys=True).encode()
    return raw, {"expected_policy_sha256":hashlib.sha256(raw).hexdigest(), "expected_release_sha256":RELEASE}

def apply(value):
    """编码并导入策略，返回 ImportResult。"""
    raw, kwargs=encoded(value)
    return apply_policy(raw, **kwargs)

@pytest.mark.parametrize("mutate", [
    lambda d: d.update(schema=True),
    lambda d: d["grants"]["source"][0].update(owner_plugin_id="*"),
    lambda d: d["grants"]["queue"][0].update(queue="unreserved"),
    lambda d: d["grants"]["queue"][0].update(kind="scheduler"),
    lambda d: d["grants"]["route"][0].update(route_path="jobs/<path:job>/export"),
    lambda d: d["grants"]["route"][0].update(permission="plugin.other.job.read"),
    lambda d: d["grants"]["package"].append({"owner_plugin_id":OWNER}),
    lambda d: d["grants"]["source"][0].update(approved=True),
])
def test_rejects_invalid_or_widened_policy(mutate):
    """验证被篡改或扩权的策略（通配所有者、未预留队列、多余字段等）全部拒绝。"""
    value=policy(); mutate(value)
    raw, kwargs=encoded(value)
    with pytest.raises(InvalidHostPolicy):
        parse_host_grants(raw,reserved_queues=DEDICATED_LANES,**kwargs)

@pytest.mark.django_db
def test_real_models_atomic_install_and_replay_preserves_revocation():
    """验证真实模型下原子安装、重放幂等，且撤销的授权不因重放复活。"""
    value=policy()
    raw, kwargs=encoded(value)
    result=apply(value)
    assert result.applied and result.created_grants==4
    assert_policy_installed(installation_id=value["installation_id"],**kwargs)
    assert PluginHostGrantInstallation.objects.filter(installation_id=value["installation_id"]).exists()
    PluginSourceMutationGrant.objects.filter(owner_plugin_id=OWNER).delete()
    assert not apply(value).applied
    assert not PluginSourceMutationGrant.objects.filter(owner_plugin_id=OWNER).exists()
    other=copy.deepcopy(value);other["grants"]["source"]=[]
    with pytest.raises(InvalidHostPolicy,match="already used"):
        apply(other)

@pytest.mark.django_db
def test_conflicting_exact_queue_does_not_insert_receipt_or_other_grants():
    """验证队列授权与既有精确分配冲突时整体拒绝，不写收据也不写其他授权。"""
    value=policy()
    row=value["grants"]["queue"][0].copy()
    row["queue"]=next(q for q in DEDICATED_LANES if q!=row["queue"])
    PluginDedicatedQueueGrant.objects.create(**row)
    with pytest.raises(InvalidHostPolicy,match="conflicts"):
        apply(value)
    assert not PluginHostGrantInstallation.objects.filter(installation_id=value["installation_id"]).exists()
    assert not PluginSourceMutationGrant.objects.filter(owner_plugin_id=OWNER).exists()
    assert PluginDedicatedQueueGrant.objects.get(owner_plugin_id=OWNER).queue==row["queue"]

@pytest.mark.django_db
def test_cli_requires_reviewed_digest_and_protected_file(tmp_path):
    """验证 CLI 要求审批摘要、受保护文件权限，并拒绝符号链接与错误摘要。"""
    value=policy(); raw,kwargs=encoded(value)
    p=tmp_path/"grants.json";p.write_bytes(raw);p.chmod(0o600)
    args=dict(policy_file=str(p),**kwargs)
    call_command("install_host_grant_policy",check=True,**args)
    assert not PluginHostGrantInstallation.objects.filter(installation_id=value["installation_id"]).exists()
    with pytest.raises(CommandError):
        call_command("install_host_grant_policy",assert_installed=True,installation_id=value["installation_id"],**kwargs)
    with pytest.raises(CommandError):
        call_command("install_host_grant_policy",apply=True,policy_file=str(p),expected_policy_sha256="b"*64,expected_release_sha256=RELEASE)
    p.chmod(0o666)
    with pytest.raises(CommandError):
        call_command("install_host_grant_policy",apply=True,**args)
    p.chmod(0o600)
    alias=tmp_path/"link.json";alias.symlink_to(p)
    with pytest.raises(CommandError):
        call_command("install_host_grant_policy",apply=True,policy_file=str(alias),**kwargs)
    call_command("install_host_grant_policy",apply=True,**args)
    call_command("install_host_grant_policy",assert_installed=True,installation_id=value["installation_id"],**kwargs)

@pytest.mark.django_db
def test_required_deployment_receipt_fails_closed_and_does_not_regrant(monkeypatch):
    """验证部署收据核验闭锁失败：未配置放行、不完整/缺失拒绝、撤销后不重发。"""
    from src.apps.plugin.core.host_grant_policy import assert_deployment_policy_from_environment
    names=("TENON_HOST_GRANT_POLICY_REQUIRED","TENON_HOST_GRANT_POLICY_INSTALLATION_ID",
           "TENON_HOST_GRANT_POLICY_SHA256","TENON_HOST_GRANT_POLICY_RELEASE_SHA256")
    for name in names:
        monkeypatch.delenv(name,raising=False)
    assert_deployment_policy_from_environment()
    monkeypatch.setenv(names[0],"1")
    with pytest.raises(InvalidHostPolicy,match="Incomplete"):
        assert_deployment_policy_from_environment()
    value=policy();raw,kwargs=encoded(value)
    for name,actual in zip(names[1:],(value["installation_id"],kwargs["expected_policy_sha256"],RELEASE)):
        monkeypatch.setenv(name,actual)
    with pytest.raises(InvalidHostPolicy,match="missing"):
        assert_deployment_policy_from_environment()
    apply(value)
    assert_deployment_policy_from_environment()
    PluginSourceMutationGrant.objects.filter(owner_plugin_id=OWNER).delete()
    assert_deployment_policy_from_environment()
    assert not PluginSourceMutationGrant.objects.filter(owner_plugin_id=OWNER).exists()
