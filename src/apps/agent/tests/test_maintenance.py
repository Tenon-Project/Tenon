"""用量折叠与维护任务的测试。

重点验证「重跑幂等」：调度器重启、手动补跑、多个调度进程并发时，
折叠结果不能让数字翻倍。累加式实现会在这里失败。
"""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from src.apps.agent import repositories as repo
from src.apps.agent.models import (
    AgentActivity,
    AgentArtifact,
    AgentJob,
    AgentRun,
    AgentUsageRollup,
    RunStatus,
)
from src.apps.agent.services import maintenance
from src.apps.user_manager.models import User


@pytest.fixture
def user(db):
    """用量归属用户。"""
    return User.objects.create(
        userName="agent_rollup_user", password="x", passwordSalt="salt-rollup",
    )


@pytest.mark.django_db
def test_rollup_creates_buckets_from_activities(user):
    """明细被折叠成小时桶，字段口径一致。"""
    repo.create_activity(
        user=user, provider_key="p", model_name="m", purpose="chat",
        input_tokens=100, output_tokens=50,
    )
    repo.create_activity(
        user=user, provider_key="p", model_name="m", purpose="chat",
        input_tokens=200, output_tokens=80,
    )

    result = maintenance.rollup_hourly()

    assert result.buckets == 1
    assert result.requests == 2
    bucket = AgentUsageRollup.objects.get()
    assert bucket.requests == 2
    assert bucket.input_tokens == 300
    assert bucket.output_tokens == 130
    assert bucket.purpose == "chat"


@pytest.mark.django_db
def test_rollup_is_idempotent_on_rerun(user):
    """重跑折叠不会让数字翻倍——这是幂等性的核心断言。"""
    repo.create_activity(
        user=user, provider_key="p", model_name="m",
        input_tokens=100, output_tokens=50,
    )

    maintenance.rollup_hourly()
    maintenance.rollup_hourly()
    maintenance.rollup_hourly()

    bucket = AgentUsageRollup.objects.get()
    assert bucket.requests == 1
    assert bucket.input_tokens == 100
    assert AgentUsageRollup.objects.count() == 1


@pytest.mark.django_db
def test_rollup_separates_by_model_and_purpose(user):
    """不同模型/用途落不同桶，不能混算。"""
    repo.create_activity(user=user, provider_key="p", model_name="m1", purpose="chat", input_tokens=10)
    repo.create_activity(user=user, provider_key="p", model_name="m2", purpose="chat", input_tokens=20)
    repo.create_activity(user=user, provider_key="p", model_name="m1", purpose="compact", input_tokens=30)

    maintenance.rollup_hourly()

    assert AgentUsageRollup.objects.count() == 3
    by_key = {
        (row.model_name, row.purpose): row.input_tokens
        for row in AgentUsageRollup.objects.all()
    }
    assert by_key == {("m1", "chat"): 10, ("m2", "chat"): 20, ("m1", "compact"): 30}


@pytest.mark.django_db
def test_rollup_ignores_rows_outside_window(user):
    """窗口外的明细不参与折叠。"""
    activity = repo.create_activity(
        user=user, provider_key="p", model_name="m", input_tokens=999,
    )
    # `created_at` 是 auto_now_add，只能用 update 改。
    AgentActivity.objects.filter(pk=activity.pk).update(
        created_at=timezone.now() - timedelta(days=10),
    )

    result = maintenance.rollup_hourly(hours=2)

    assert result.buckets == 0
    assert AgentUsageRollup.objects.count() == 0


@pytest.mark.django_db
def test_reclaim_stale_runs_closes_old_running_run(user):
    """超时未完成的运行被收敛为失败，前端不再永久显示"生成中"。"""
    session = repo.create_session(user, title="卡住的会话")
    run = repo.create_run(session.pk, user_message="hi")
    AgentRun.objects.filter(pk=run.pk).update(
        created_at=timezone.now() - timedelta(hours=2),
        updated_at=timezone.now() - timedelta(hours=2),
    )

    reclaimed = maintenance.reclaim_stale_runs(minutes=30)

    assert reclaimed == 1
    refreshed = AgentRun.objects.get(pk=run.pk)
    assert refreshed.status == RunStatus.FAILED
    assert "超时" in refreshed.error_message


@pytest.mark.django_db
@pytest.mark.parametrize("status", [RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.WAITING_APPROVAL])
def test_preserve_active_or_waiting_run(user, status):
    session = repo.create_session(user, title="后台任务")
    run = repo.create_run(session.pk, user_message="检查进度")
    old = timezone.now() - timedelta(hours=3)
    AgentRun.objects.filter(pk=run.pk).update(
        status=status, created_at=old, updated_at=timezone.now() if status == RunStatus.RUNNING else old,
    )
    assert maintenance.reclaim_stale_runs() == 0
    run.refresh_from_db()
    assert run.status == status


@pytest.mark.django_db
def test_reclaim_leaves_fresh_run_running(user):
    """刚创建不久的运行不能被误杀——那会中断正在进行中的回答。"""
    session = repo.create_session(user, title="进行中")
    run = repo.create_run(session.pk, user_message="hi")

    reclaimed = maintenance.reclaim_stale_runs(minutes=30)

    assert reclaimed == 0
    assert AgentRun.objects.get(pk=run.pk).status == RunStatus.RUNNING


@pytest.mark.django_db
def test_reclaim_does_not_touch_completed_run(user):
    """已完成的运行不会被改成失败。"""
    session = repo.create_session(user, title="已完成")
    run = repo.create_run(session.pk, user_message="hi")
    repo.complete_run(run.pk)
    AgentRun.objects.filter(pk=run.pk).update(
        created_at=timezone.now() - timedelta(hours=2),
    )

    assert maintenance.reclaim_stale_runs(minutes=30) == 0
    assert AgentRun.objects.get(pk=run.pk).status == RunStatus.COMPLETED


@pytest.mark.django_db
def test_purge_artifacts_expires_and_deletes_object(user, monkeypatch):
    """过期产物被置 expired 且对象被删除。"""
    from src.apps.agent.services import artifacts as artifact_service

    deleted_keys: list[str] = []

    def fake_delete(key: str) -> bool:
        """记录被删除的对象键并返回成功。"""
        deleted_keys.append(key)
        return True

    monkeypatch.setattr(artifact_service, "delete_object", fake_delete)

    artifact = repo.create_artifact(
        user, file_name="old.txt", content_type="text/plain", size_bytes=10,
    )
    AgentArtifact.objects.filter(pk=artifact.pk).update(
        expires_at=timezone.now() - timedelta(hours=1),
    )

    result = maintenance.purge_artifacts()

    assert result["expired"] == 1
    assert result["objects_deleted"] == 1
    assert deleted_keys == [artifact.object_key]
    assert AgentArtifact.objects.get(pk=artifact.pk).status == "expired"


@pytest.mark.django_db
def test_purge_artifacts_leaves_unexpired(user):
    """未过期产物不被清理。"""
    artifact = repo.create_artifact(
        user, file_name="fresh.txt", content_type="text/plain", size_bytes=10,
    )

    result = maintenance.purge_artifacts()

    assert result["expired"] == 0
    assert AgentArtifact.objects.get(pk=artifact.pk).status == "pending"


@pytest.mark.django_db
def test_usage_sink_records_activity_with_context(user):
    """记账出口把用量落库，并从 contextvar 取归属。"""
    from src.apps.agent.services import usage as usage_service

    session = repo.create_session(user, title="记账会话")
    run = repo.create_run(session.pk, user_message="hi")

    with usage_service.usage_context(
        user_id=int(user.pk), session_id=session.pk, run_id=run.pk, client_ip="10.0.0.1",
    ):
        usage_service.record_usage(
            provider_key="p",
            model_name="m",
            purpose="chat",
            input_tokens=12,
            output_tokens=7,
            streamed=True,
            latency_ms=850,
        )

    activity = AgentActivity.objects.get(user=user)
    assert activity.session_id == session.pk
    assert activity.run_id == run.pk
    assert activity.input_tokens == 12
    assert activity.output_tokens == 7
    assert activity.streamed is True
    assert activity.duration_ms == 850
    assert activity.client_ip == "10.0.0.1"


@pytest.mark.django_db
def test_usage_record_failure_never_raises(user, monkeypatch):
    """记账失败不能抛出：已成功的 LLM 请求不该因记账变成错误。"""
    from src.apps.agent.services import usage as usage_service

    def broken(**kwargs):
        """模拟数据库不可用：记账写入直接抛错。"""
        raise RuntimeError("db down")

    monkeypatch.setattr(repo, "create_activity", broken)

    # 不抛异常即为通过。
    usage_service.record_usage(
        provider_key="p", model_name="m", purpose="chat",
        input_tokens=1, output_tokens=1, streamed=False, latency_ms=1,
    )


@pytest.mark.django_db
def test_governance_sink_is_idempotent(user):
    """挂接口可以重复调用，不产生重复注册。"""
    from src.apps.agent.services import usage as usage_service

    usage_service.apply_governance_hook()
    usage_service.apply_governance_hook()

    from src.apps.core.llm import governance
    assert governance._usage_sink is usage_service.record_usage


@pytest.mark.django_db
def test_governance_emits_to_sink(user):
    """模型层的计量真的会调出口。"""
    from src.apps.agent.services import usage as usage_service
    from src.apps.core.llm import governance

    usage_service.apply_governance_hook()

    governance._emit_usage(governance.UsageRecord(
        provider_key="p",
        model_name="m",
        purpose="compact",
        input_tokens=5,
        output_tokens=3,
        streamed=False,
        latency_ms=120,
    ))

    activity = AgentActivity.objects.get()
    assert activity.purpose == "compact"
    assert activity.input_tokens == 5


INSTALL_ERROR_MARKER = "安装任务超时未完成"


def _make_install_job(user, status: str = "running", timeout_seconds: int = 600):
    """造一条扩展安装任务投影（绕过 API 直建，控制状态与超时）。"""
    import uuid as _uuid

    job = repo.create_job(
        user,
        scope="extension_install",
        payload={"kind": "skill", "key": "demo-skill"},
        timeout_seconds=timeout_seconds,
        idempotency_key=f"extension-install:test:{user.pk}:{_uuid.uuid4().hex[:8]}",
    )
    AgentJob.objects.filter(pk=job.pk).update(status=status, updated_at=job.updated_at)
    job.refresh_from_db()
    return job


def _backdate_updated(job, minutes_ago: int):
    """回拨 updated_at（save 会触发 auto_now 重赋值，必须 ORM update）。"""
    AgentJob.objects.filter(pk=job.pk).update(
        updated_at=timezone.now() - timedelta(minutes=minutes_ago),
    )
    job.refresh_from_db()
    return job


@pytest.mark.django_db
def test_reclaim_stale_extension_install_converges_running(user):
    """工作进程 worker 崩溃后 running 卡 30 分钟（> timeout 600s + grace）→ 收敛 failed。"""
    job = _make_install_job(user, status="running")
    _backdate_updated(job, minutes_ago=30)

    reclaimed = maintenance.reclaim_stale_extension_installs()

    assert reclaimed == 1
    job.refresh_from_db()
    assert job.status == "failed"
    assert INSTALL_ERROR_MARKER in job.error_message
    assert job.result is None


@pytest.mark.django_db
def test_reclaim_stale_extension_install_converges_queued(user):
    """队列入队项丢失（调度/worker 重启）后 queued 超龄同样收敛。"""
    job = _make_install_job(user, status="queued")
    _backdate_updated(job, minutes_ago=20)

    reclaimed = maintenance.reclaim_stale_extension_installs()

    assert reclaimed == 1
    job.refresh_from_db()
    assert job.status == "failed"


@pytest.mark.django_db
def test_reclaim_fresh_install_is_untouched(user):
    """刚创建/刚进 running 的任务不触碰（正常下载在 timeout 内完成）。"""
    job = _make_install_job(user, status="running")
    # updated_at ≈ 当前，远未到 600s + grace。
    reclaimed = maintenance.reclaim_stale_extension_installs()

    assert reclaimed == 0
    job.refresh_from_db()
    assert job.status == "running"


@pytest.mark.django_db
def test_reclaim_respects_per_job_timeout(user):
    """逐行按各自 timeout_seconds 精判：短超时先判死、长超时不被误伤。"""
    quick = _make_install_job(user, status="running", timeout_seconds=60)
    slow = _make_install_job(user, status="running", timeout_seconds=3600)
    _backdate_updated(quick, minutes_ago=5)   # 5min > 60s + 120s grace → 判死
    _backdate_updated(slow, minutes_ago=5)    # 5min ≪ 1h + grace → 不动

    reclaimed = maintenance.reclaim_stale_extension_installs()

    assert reclaimed == 1
    quick.refresh_from_db()
    slow.refresh_from_db()
    assert quick.status == "failed"
    assert slow.status == "running"


@pytest.mark.django_db
def test_reclaim_is_idempotent_across_rounds(user):
    """两个调度周期连扫只收敛一次（状态迁移表禁止 failed→failed）。"""
    job = _make_install_job(user, status="running")
    _backdate_updated(job, minutes_ago=30)

    first = maintenance.reclaim_stale_extension_installs()
    second = maintenance.reclaim_stale_extension_installs()

    assert first == 1
    assert second == 0
    job.refresh_from_db()
    assert job.status == "failed"
    assert job.version == 2  # 只推进了一次


@pytest.mark.django_db
def test_reclaim_ignores_terminal_and_non_install_jobs(user):
    """终态投影与其他 scope 的任务不进入候选。"""
    failed = _make_install_job(user, status="running")
    _backdate_updated(failed, minutes_ago=30)
    _backdate_updated(
        repo.create_job(user, scope="other_work", idempotency_key="other-job-1"),
        minutes_ago=60,
    )

    reclaimed = maintenance.reclaim_stale_extension_installs()

    assert reclaimed == 1
    failed.refresh_from_db()
    assert failed.status == "failed"


@pytest.mark.django_db
def test_late_worker_after_convergence_cannot_resurrect(user):
    """收敛后晚到的 worker 因 failed→running 非法迁移被 handler 自动跳过。"""
    job = _make_install_job(user, status="running")
    _backdate_updated(job, minutes_ago=30)
    maintenance.reclaim_stale_extension_installs()

    assert repo.advance_job(job.pk, "running") is False
    job.refresh_from_db()
    assert job.status == "failed"
