"""标准注册表 / 内置 profile / 派生联动（离线单测）。"""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from src.acceptance.params import ParamError, ResolutionView, resolve
from src.acceptance.profiles import (
    build_default_registry,
    build_sources,
    default_profile_values,
    resolve_all,
)


def test_default_registry_validates() -> None:
    """验证默认注册表声明自洽：依赖齐备、无环且关键参数在册。"""
    registry = build_default_registry()
    registry.validate()  # 依赖齐备且无环
    assert 'admin_password' in registry.names()
    assert 'port_nginx' in registry.names()


def test_default_derivation_test_stack() -> None:
    """验证 test-stack profile 下派生链（URL/镜像/目录/端口）正确联动。"""
    params = resolve_all(cli_params={'run_name': 'acc123'}, env={})
    assert params.values['profile'] == 'test-stack'
    # 派生链：端口 → URL / 镜像 tag / 工作目录
    assert params.values['panel_base_url'] == 'http://127.0.0.1:28080'
    assert params.values['panel_api_url'] == 'http://127.0.0.1:28000'
    assert params.values['image_django'] == 'tenon-django:acc123'
    assert params.values['image_gateway'] == 'tenon/node-gateway:acc123'
    assert params.values['image_node_amd64'] == 'tenon/test-node:acc123-amd64'
    # 工作目录锚定仓库根（相对路径会随 CWD 漂移）
    repo_root = str(params.values['repo_root'])
    assert params.values['work_dir'] == f'{repo_root}/work/acc123'
    assert params.values['state_file'] == f'{repo_root}/work/acc123/params.json'
    assert params.values['node_cpu_run_dir'] == '/tmp/acc123/node-run'
    assert params.values['node_gpu_dir'] == '/var/tmp/acc123-gpu'
    # 数据库访问端口跟随 port_pg
    assert params.values['db_access_port'] == 25432
    assert params.values['db_access_host'] == '127.0.0.1'
    # 无 external_ip 时 S3 公共端点回环
    assert params.values['s3_public_endpoint'] == '127.0.0.1:29000'


def test_derives_follow_external_ip_run_state() -> None:
    """验证运行态中的 external_ip 会带动对外端点派生值更新。"""
    params = resolve_all(cli_params={}, env={},
                         run_state={'external_ip': '10.0.0.5'})
    assert params.values['s3_public_endpoint'] == '10.0.0.5:29000'
    assert params.values['gateway_mtls_external'] == '10.0.0.5:28443'
    assert params.values['panel_external_url'] == '10.0.0.5:28000'


def test_env_layer_acceptance_convention() -> None:
    """验证 ACCEPTANCE_ 前缀环境变量按约定覆盖参数并传导到派生值。"""
    params = resolve_all(cli_params={},
                         env={'ACCEPTANCE_PORT_PG': '25433'})
    assert params.values['port_pg'] == 25433
    assert params.provenance['port_pg'] == 'env'
    # 派生跟随 env 覆盖
    assert params.values['db_access_port'] == 25433


def test_cli_beats_env() -> None:
    """验证命令行参数优先级高于环境变量。"""
    params = resolve_all(cli_params={'port_pg': '25434'},
                         env={'ACCEPTANCE_PORT_PG': '25433'})
    assert params.values['port_pg'] == 25434
    assert params.provenance['port_pg'] == 'cli'


def test_suite_layer_is_lowest_priority() -> None:
    """套件 params 是最低优先级默认值：suite < profile < env < cli < run。"""
    # suite 提供，其余来源未覆盖 → 取 suite，provenance 标注来源
    params = resolve_all(cli_params={}, env={},
                         suite_params={'plugins_to_enable': 'training-core'})
    assert params.values['plugins_to_enable'] == 'training-core'
    assert params.provenance['plugins_to_enable'] == 'suite'
    # env 覆盖 suite
    params = resolve_all(cli_params={},
                         env={'ACCEPTANCE_PLUGINS_TO_ENABLE': 'captcha-oauth2'},
                         suite_params={'plugins_to_enable': 'training-core'})
    assert params.values['plugins_to_enable'] == 'captcha-oauth2'
    assert params.provenance['plugins_to_enable'] == 'env'
    # cli 覆盖 suite
    params = resolve_all(cli_params={'plugins_to_enable': 'site-watch'},
                         env={},
                         suite_params={'plugins_to_enable': 'training-core'})
    assert params.values['plugins_to_enable'] == 'site-watch'
    assert params.provenance['plugins_to_enable'] == 'cli'
    # run（运行态回写）覆盖 suite
    params = resolve_all(cli_params={}, env={},
                         run_state={'plugins_to_enable': 'scm-gitea'},
                         suite_params={'plugins_to_enable': 'training-core'})
    assert params.values['plugins_to_enable'] == 'scm-gitea'


def test_suite_params_unknown_key_fails_fast() -> None:
    """套件 params 写错键名立即报错（静默忽略会退化成干净栈无声失败）。"""
    with pytest.raises(ParamError, match='未注册参数'):
        resolve_all(cli_params={}, env={},
                    suite_params={'plugins_to_enabl': 'training-core'})


def test_dev_profile_overrides() -> None:
    """验证 dev profile 覆盖端口与节点模式，且 test-stack 无额外默认值。"""
    params = resolve_all(cli_params={'profile': 'dev'}, env={})
    assert params.values['port_nginx'] == 8000
    assert params.values['port_panel'] == 8000
    assert params.values['node_cpu_mode'] == 'none'
    assert params.values['node_gpu_mode'] == 'none'
    assert default_profile_values('test-stack') == {}


def test_profile_yaml_beats_builtin_defaults() -> None:
    """验证 profile YAML 覆盖内置默认值并带动派生值。"""
    with tempfile.TemporaryDirectory() as tmp:
        profile = Path(tmp) / 'profile.yml'
        profile.write_text('port_nginx: 8081\n', encoding='utf-8')
        params = resolve_all(profile_path=str(profile), env={})
        assert params.values['port_nginx'] == 8081
        assert params.values['panel_base_url'] == 'http://127.0.0.1:8081'


def test_scaffold_credentials_masked() -> None:
    """验证敏感凭据在展示副本中被掩码，不泄漏明文。"""
    params = resolve_all(cli_params={}, env={})
    registry = build_default_registry()
    assert 'admin_password' in params.sensitive
    assert params.masked(registry)['admin_password'] == '********'
    # 展示副本不泄漏安装口令
    assert params.masked(registry)['install_db_password'] == '********'


def test_run_name_pattern_enforced() -> None:
    """验证 run_name 的字符集与长度约束被强制执行。"""
    with pytest.raises(ParamError):
        resolve_all(cli_params={'run_name': 'Bad-Name'}, env={})
    with pytest.raises(ParamError):
        resolve_all(cli_params={'run_name': 'a' * 40}, env={})


def test_choice_enforced_for_modes() -> None:
    """验证枚举型参数拒绝枚举外的取值。"""
    with pytest.raises(ParamError, match='枚举'):
        resolve_all(cli_params={'node_cpu_mode': 'docker'}, env={})


def test_probe_runs_after_its_dependencies() -> None:
    """探测顺序回归：探测执行时其读取的派生依赖必须已在视图。

    历史缺陷：探测参数未声明 depends_on，拓扑序先于 panel_api_url /
    db_access_* 的派生执行；run 层回灌含派生值时侥幸取到值，
    run_state_snapshot 剔除派生值后暴露为批量「缺少 panel_api_url」。
    """
    seen: dict[str, object] = {}

    def probe_install_state(view: ResolutionView) -> str:
        """替身探测器：记录面板 API 派生值是否已入视图。"""
        seen['panel_api_url'] = view.get('panel_api_url')
        return 'installed'

    def probe_totp(view: ResolutionView) -> None:
        """替身探测器：记录数据库访问派生值是否已入视图。"""
        seen['db_access_port'] = view.get('db_access_port')
        seen['db_access_host'] = view.get('db_access_host')
        return None

    registry = build_default_registry()
    sources = build_sources(registry, cli_params={'run_name': 'ord1'}, env={})
    params = resolve(registry, sources,
                     probes={'install_state': probe_install_state,
                             'totp_secret': probe_totp})
    assert seen['panel_api_url'], '面板 API 派生值须在探测前入视图'
    assert seen['db_access_port'] and seen['db_access_host'], \
        '数据库访问派生值须在 TOTP 探测前入视图'
    assert params.values['install_state'] == 'installed'
