"""运维阶段（op）注册表与降级演练门禁（离线单测）。"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from src.acceptance.evidence import RunContext
from src.acceptance.ops import OPS, OpsError, s3_degrade, tdengine_recover
from src.acceptance.params import ResolvedParams
from src.acceptance.profiles import build_default_registry


def _params(work_dir: Path) -> ResolvedParams:
    return ResolvedParams(
        values={'work_dir': str(work_dir)}, provenance={},
        missing=(), sensitive=frozenset())


def _ctx(tmp_path: Path, params: ResolvedParams) -> RunContext:
    return RunContext(tmp_path / 'work', tmp_path / 'report',
                      params, build_default_registry())


def test_ops_registry_frozen() -> None:
    assert set(OPS) == {'s3_degrade', 's3_recover',
                        'tdengine_degrade', 'tdengine_recover',
                        'node_health'}
    with pytest.raises(TypeError):
        OPS['nope'] = s3_degrade  # type: ignore[index]


def test_s3_degrade_requires_receipt(tmp_path: Path) -> None:
    params = _params(tmp_path)
    with pytest.raises(OpsError, match='rustfs'):
        s3_degrade(_ctx(tmp_path, params), params)


def test_tdengine_recover_requires_receipt(tmp_path: Path) -> None:
    params = _params(tmp_path)
    with pytest.raises(OpsError, match='tdengine'):
        tdengine_recover(_ctx(tmp_path, params), params)


def test_s3_degrade_with_receipt_stops_container(tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    """带回执时按回执容器名精确 docker stop（命令被拦截，不真实执行）。"""
    from src.acceptance import ops

    captured: list[list[str]] = []

    def fake_run(cmd: list[str], ctx: Any, timeout: float,
                 log_cmd: bool = True) -> str:
        captured.append(cmd)
        return ''

    monkeypatch.setattr(ops, 'run_command', fake_run)
    (tmp_path / 'stack-receipt.json').write_text(
        '{"containers": {"rustfs": "ac_x_rustfs"}}', encoding='utf-8')
    result = s3_degrade(_ctx(tmp_path, _params(tmp_path)), _params(tmp_path))
    assert captured == [['docker', 'stop', 'ac_x_rustfs']]
    assert 'ac_x_rustfs' in result
