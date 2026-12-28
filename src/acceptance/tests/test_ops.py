"""运维阶段（op）注册表与降级演练门禁（离线单测）。"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from src.acceptance.evidence import RunContext
from src.acceptance.ops import OPS, OpsError, s3_degrade, s3_recover, tdengine_recover
from src.acceptance.params import ResolvedParams
from src.acceptance.profiles import build_default_registry


def _params(work_dir: Path) -> ResolvedParams:
    """构造仅含工作目录的最小参数集。"""
    return ResolvedParams(
        values={'work_dir': str(work_dir)}, provenance={},
        missing=(), sensitive=frozenset())


def _ctx(tmp_path: Path, params: ResolvedParams) -> RunContext:
    """构造指向临时目录的运行上下文。"""
    return RunContext(tmp_path / 'work', tmp_path / 'report',
                      params, build_default_registry())


def test_ops_registry_frozen() -> None:
    """验证 op 注册表内容固定且禁止运行时改写。"""
    assert set(OPS) == {'s3_degrade', 's3_recover',
                        'tdengine_degrade', 'tdengine_recover',
                        'node_health'}
    with pytest.raises(TypeError):
        OPS['nope'] = s3_degrade  # type: ignore[index]


def test_s3_degrade_requires_receipt(tmp_path: Path) -> None:
    """验证缺少栈回执时 S3 降级明确报错而非静默跳过。"""
    params = _params(tmp_path)
    with pytest.raises(OpsError, match='rustfs'):
        s3_degrade(_ctx(tmp_path, params), params)


def test_tdengine_recover_requires_receipt(tmp_path: Path) -> None:
    """验证缺少栈回执时 TDengine 恢复明确报错。"""
    params = _params(tmp_path)
    with pytest.raises(OpsError, match='tdengine'):
        tdengine_recover(_ctx(tmp_path, params), params)


def test_s3_degrade_with_receipt_drives_detection(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    """停容器后必须驱动面板侧 S3 降级探测并断言状态机已降级。

    只停容器不会进入降级态（产品检测是读写驱动、无周期存活探测）：
    必须由面板容器执行一次 S3 读，且产品状态机报 degraded 才算成功
    （真实验收降级通知 90s 超时的根因）。
    """
    from src.acceptance import ops

    captured: list[list[str]] = []

    def fake_run(cmd: list[str], ctx: Any, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：记录命令并对 exec 调用返回降级状态。"""
        captured.append(cmd)
        if cmd[:2] == ['docker', 'exec']:
            return 'mode=degraded'
        return ''

    monkeypatch.setattr(ops, 'run_command', fake_run)
    (tmp_path / 'stack-receipt.json').write_text(
        '{"containers": {"rustfs": "ac_x_rustfs", "django": "ac_x_django"}}',
        encoding='utf-8')
    result = s3_degrade(_ctx(tmp_path, _params(tmp_path)), _params(tmp_path))
    assert captured[0] == ['docker', 'stop', 'ac_x_rustfs']
    assert captured[1][:3] == ['docker', 'exec', 'ac_x_django']
    # 必须走 manage.py shell：裸 python -c 无应用注册表，事件→通知链路断
    assert captured[1][3:6] == ['python', 'manage.py', 'shell']
    assert 'open_s3_read_stream' in captured[1][-1]
    assert 'degraded' in result


def test_s3_degrade_fails_when_not_degraded(tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """停容器后 S3 仍可达（mode=ok）：显式失败，不假装降级演练成功
    （后续降级通知用例会必然超时，早失败优于 90s 后才发现）。"""
    from src.acceptance import ops

    def fake_run(cmd: list[str], ctx: Any, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：始终返回未降级状态。"""
        return 'mode=ok'

    monkeypatch.setattr(ops, 'run_command', fake_run)
    (tmp_path / 'stack-receipt.json').write_text(
        '{"containers": {"rustfs": "ac_x_rustfs", "django": "ac_x_django"}}',
        encoding='utf-8')
    with pytest.raises(OpsError, match='未驱动 S3 降级'):
        s3_degrade(_ctx(tmp_path, _params(tmp_path)), _params(tmp_path))


def test_s3_recover_uses_state_health_field(tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """健康探测模板必须走 .State.Health：docker inspect 的顶层 .Health 键
    不存在，Go 模板直接报 map has no entry 退出码 1（真实验收 s3_recover
    失败根因）；无 healthcheck 容器返回 none 视为已恢复。"""
    from src.acceptance import ops

    captured: list[list[str]] = []

    def fake_run(cmd: list[str], ctx: Any, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：inspect 返回 none 表示无健康检查。"""
        captured.append(cmd)
        if cmd[:2] == ['docker', 'inspect']:
            return 'none'
        return ''

    monkeypatch.setattr(ops, 'run_command', fake_run)
    (tmp_path / 'stack-receipt.json').write_text(
        '{"containers": {"rustfs": "ac_x_rustfs"}}', encoding='utf-8')
    params = ResolvedParams(
        values={'work_dir': str(tmp_path), 'port_s3': 29002},
        provenance={}, missing=(), sensitive=frozenset())
    result = s3_recover(_ctx(tmp_path, params), params)
    template = next(c for c in captured if c[1] == 'inspect')[3]
    assert '.State.Health' in template
    assert result.startswith('S3 已恢复')
