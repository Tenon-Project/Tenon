"""标准验收参数注册表与内置环境 profile。

所有验收步骤只从这里取值，禁止在步骤内部硬编码端口/凭据/地址。
profile 分两类内置默认：

- ``test-stack``：docker-compose.test.yml 独立栈（本机 arm64），宿主端口
  默认沿用 12-11 验收契约（127.0.0.1 高端口），端口冲突时由
  :mod:`src.acceptance.stack` 自动改绑并在运行态回写；
- ``dev``：本机 runserver 开发栈（只读探测，不做栈生命周期管理）。

敏感值（口令/令牌）的内置默认仅限测试栈固定凭据；节点 bootstrap token、
client token 等运行时凭据只出现在运行态文件（0600）。
"""
from __future__ import annotations

import re
from typing import Any, Callable, Mapping

from src.acceptance.params import (
    ParamError,
    ParamKind,
    ParamRegistry,
    ParamSpec,
    ResolutionView,
    SourceStack,
    resolve,
)

_PROFILE_CHOICE = ('test-stack', 'dev')


def _repo_root(view: ResolutionView) -> str:
    """仓库根目录（本包位于 <root>/src/acceptance/）。"""
    from pathlib import Path

    return str(Path(__file__).resolve().parents[2])


def _stack_project_name(view: ResolutionView) -> str:
    """派生 Docker Compose 项目名。

    Args:
        view: 参数解析视图。

    Returns:
        项目名，缺省 smtest。
    """
    return view.get('run_name', 'smtest')


def _image_django(view: ResolutionView) -> str:
    """派生 Django 应用镜像标签。

    Args:
        view: 参数解析视图。

    Returns:
        镜像引用字符串。
    """
    return f'tenon-django:{view.get("run_name", "smtest")}'


def _image_gateway(view: ResolutionView) -> str:
    """派生 Go 网关镜像标签。

    Args:
        view: 参数解析视图。

    Returns:
        镜像引用字符串。
    """
    return f'tenon/node-gateway:{view.get("run_name", "smtest")}'


def _image_node_amd64(view: ResolutionView) -> str:
    """派生 x86_64 测试节点镜像标签。

    Args:
        view: 参数解析视图。

    Returns:
        镜像引用字符串。
    """
    return f'tenon/test-node:{view.get("run_name", "smtest")}-amd64'


def _panel_base_url(view: ResolutionView) -> str:
    """派生面板反向代理基址。

    Args:
        view: 参数解析视图。

    Returns:
        本机 nginx 基址。
    """
    return f'http://127.0.0.1:{view.get("port_nginx", 28080)}'


def _panel_api_url(view: ResolutionView) -> str:
    """派生面板 API 直连基址。

    Args:
        view: 参数解析视图。

    Returns:
        本机 Django 端口基址。
    """
    return f'http://127.0.0.1:{view.get("port_panel", 28000)}'


def _s3_public_endpoint(view: ResolutionView) -> str:
    """派生对象存储对外可达端点。

    Args:
        view: 参数解析视图。

    Returns:
        host:port 形式的端点。
    """
    external_ip = view.get('external_ip')
    if not external_ip:
        # 本地节点（Mac 进程）场景下宿主回环即可
        return f'127.0.0.1:{view.get("port_s3", 29000)}'
    return f'{external_ip}:{view.get("port_s3", 29000)}'


def _gateway_mtls_local(view: ResolutionView) -> str:
    """派生网关 mTLS 的本机监听端点。

    Args:
        view: 参数解析视图。

    Returns:
        host:port 形式的端点。
    """
    return f'127.0.0.1:{view.get("port_gateway_mtls", 28443)}'


def _gateway_mtls_external(view: ResolutionView) -> str:
    """派生网关 mTLS 的对外可达端点。

    Args:
        view: 参数解析视图。

    Returns:
        host:port 形式的端点。
    """
    external_ip = view.get('external_ip') or '127.0.0.1'
    return f'{external_ip}:{view.get("port_gateway_mtls", 28443)}'


def _panel_external_url(view: ResolutionView) -> str:
    """派生面板的对外可达地址。

    Args:
        view: 参数解析视图。

    Returns:
        host:port 形式的地址。
    """
    external_ip = view.get('external_ip') or '127.0.0.1'
    return f'{external_ip}:{view.get("port_panel", 28000)}'


def _db_access_host(view: ResolutionView) -> str:
    """派生数据库访问主机（测试栈固定本机）。

    Args:
        view: 参数解析视图。

    Returns:
        回环地址。
    """
    return '127.0.0.1'


def _db_access_port(view: ResolutionView) -> int:
    """派生数据库访问端口。

    Args:
        view: 参数解析视图。

    Returns:
        端口号。
    """
    return int(view.get('port_pg', 25432))


def _db_access_user(view: ResolutionView) -> str:
    """派生数据库访问用户名。

    Args:
        view: 参数解析视图。

    Returns:
        用户名。
    """
    return view.get('install_db_user', 'Tenon')


def _db_access_password(view: ResolutionView) -> str:
    """派生数据库访问密码。

    Args:
        view: 参数解析视图。

    Returns:
        密码。
    """
    return view.get('install_db_password', 'Tenon')


def _db_access_name(view: ResolutionView) -> str:
    """派生数据库名。

    Args:
        view: 参数解析视图。

    Returns:
        数据库名。
    """
    return view.get('install_db_name', 'sm_sys_data')


def _abs_work_root(view: ResolutionView) -> str:
    """相对 work_root 锚定仓库根（防止 CWD 漂移让运行目录/回执散落：
    Playwright 子进程 cwd 在 web_develop，相对路径会被解析错位）。"""
    from pathlib import Path

    root = str(view.get('work_root', 'work'))
    if root.startswith('/'):
        return root
    return str(Path(_repo_root(view)) / root)


def _state_file(view: ResolutionView) -> str:
    """派生运行态参数文件路径。

    Args:
        view: 参数解析视图。

    Returns:
        params.json 的绝对路径。
    """
    return f'{_abs_work_root(view)}/{view.get("run_name", "smtest")}/params.json'


def _node_cpu_run_dir(view: ResolutionView) -> str:
    """派生 CPU 节点进程的运行目录。

    Args:
        view: 参数解析视图。

    Returns:
        运行目录绝对路径。
    """
    from pathlib import Path

    return str(Path('/tmp') / view.get('run_name', 'smtest') / 'node-run')


def _node_gpu_dir(view: ResolutionView) -> str:
    """派生 GPU 节点的持久数据目录。

    Args:
        view: 参数解析视图。

    Returns:
        目录绝对路径。
    """
    return f'/var/tmp/{view.get("run_name", "smtest")}-gpu'


def _work_dir(view: ResolutionView) -> str:
    """派生本轮运行的工作目录。

    Args:
        view: 参数解析视图。

    Returns:
        工作目录绝对路径。
    """
    return f'{_abs_work_root(view)}/{view.get("run_name", "smtest")}'


def build_default_registry() -> ParamRegistry:
    """构建标准参数注册表（显式声明，禁止反射收集）。"""
    reg = ParamRegistry()
    k = ParamKind

    # ── 环境与运行 ────────────────────────────────────────────────
    reg.add('profile', k.STR, '环境 profile：test-stack=compose 独立栈，dev=本机 runserver',
            default='test-stack', choices=_PROFILE_CHOICE, group='env')
    reg.add('run_name', k.STR, '本轮验收运行名（compose 项目名/目录名/镜像 tag 前缀）',
            default='smtest', pattern=re.compile(r'[a-z0-9][a-z0-9-]{1,31}'), group='env')
    reg.add('repo_root', k.STR, '仓库根目录（自动派生，一般无需覆盖）',
            depends_on=(), derive=_repo_root, group='env')
    reg.add('work_root', k.STR, '工作目录根（栈副本/运行态回执；单轮可清理，'
                                '运行证据不落此处——见 records_root）',
            default='work', group='env')
    reg.add('records_root', k.STR,
            '持久记录层根（每轮运行证据 + 历史索引；与可清理的 work/ 分离，'
            '清理工作层不得销毁不可再生的截图/trace/日志/报告）',
            default='.acceptance', group='env')
    reg.add('work_dir', k.STR, '本轮工作目录（派生：work_root/run_name）',
            depends_on=('work_root', 'run_name'), derive=_work_dir, group='env')
    reg.add('state_file', k.STR, '运行态参数文件（探测值/凭据回写，0600）',
            depends_on=('work_root', 'run_name'), derive=_state_file, group='env')
    reg.add('panel_ready_timeout_sec', k.INT,
            '面板就绪等待上限（秒；宿主高负载时迁移链可超默认值，需上调）',
            default=900, group='env')

    # ── 面板访问 ─────────────────────────────────────────────────
    reg.add('port_nginx', k.INT, '面板 nginx 宿主端口（浏览器入口）', default=28080, group='panel')
    reg.add('port_panel', k.INT, '面板 API 直连宿主端口（节点 server/脚本入口）', default=28000, group='panel')
    reg.add('panel_base_url', k.STR, '浏览器入口 URL（派生，可覆盖）',
            depends_on=('port_nginx',), derive=_panel_base_url, group='panel')
    reg.add('panel_api_url', k.STR, 'API 直连 URL（派生，可覆盖）',
            depends_on=('port_panel',), derive=_panel_api_url, group='panel')
    reg.add('admin_username', k.STR, '管理员用户名', default='admin', group='accounts')
    reg.add('admin_password', k.PASSWORD, '管理员口令（测试栈固定默认）', default='Admin@123', group='accounts')
    reg.add('dev1_username', k.STR, '普通用户（developer）用户名', default='dev1', group='accounts')
    reg.add('dev1_password', k.PASSWORD, '普通用户口令', default='Dev@12345', group='accounts')
    reg.add('viewer1_username', k.STR, '只读用户（viewer）用户名', default='viewer1', group='accounts')
    reg.add('viewer1_password', k.PASSWORD, '只读用户口令', default='View@12345', group='accounts')

    # ── 栈端口 ───────────────────────────────────────────────────
    reg.add('port_s3', k.INT, 'S3 公共宿主端口（远端节点可达）', default=29000, group='stack')
    reg.add('port_s3_console', k.INT, 'S3 控制台宿主端口', default=29001, group='stack')
    reg.add('port_pg', k.INT, 'PostgreSQL 宿主端口', default=25432, group='stack')
    reg.add('port_redis', k.INT, 'Redis 宿主端口', default=26379, group='stack')
    reg.add('port_tdengine', k.INT, 'TDengine REST 宿主端口', default=26041, group='stack')
    reg.add('port_tdengine_ws', k.INT, 'TDengine WS 宿主端口', default=26030, group='stack')
    reg.add('port_gateway_mtls', k.INT, '节点网关 mTLS 宿主端口（远端可达）', default=28443, group='stack')
    reg.add('port_gateway_ws', k.INT, '节点网关 WS 宿主端口', default=28090, group='stack')
    reg.add('port_gateway_term', k.INT, '节点网关终端记录宿主端口', default=29443, group='stack')
    reg.add('port_git_gateway', k.INT, 'git 数据面宿主端口', default=28011, group='stack')
    reg.add('compose_base', k.STR, '测试栈基础 compose 文件', default='docker-compose.test.yml', group='stack')
    reg.add('image_build', k.STR, '镜像构建策略：missing=tag 存在即跳过，always=强制重建',
            default='missing', choices=('missing', 'always'), group='stack')
    reg.add('image_django', k.STR, '面板/worker/scheduler 镜像 tag（派生）',
            depends_on=('run_name',), derive=_image_django, group='stack')
    reg.add('image_gateway', k.STR, '节点网关镜像 tag（派生）',
            depends_on=('run_name',), derive=_image_gateway, group='stack')
    reg.add('image_node_amd64', k.STR, 'GPU 节点 amd64 镜像 tag（派生）',
            depends_on=('run_name',), derive=_image_node_amd64, group='stack')
    reg.add('do_install', k.BOOL, 'stack up 是否执行无头安装（已安装时自动跳过）',
            default=True, group='stack')
    reg.add('do_enable_plugins', k.BOOL, 'stack up 是否执行插件启用审批闭环',
            default=True, group='stack')
    reg.add('pip_index_url', k.STR,
            '栈内 Python 服务 pip 索引（插件隔离依赖安装；pypi.org 国际线不稳定'
            '——真实事件 20261215-181226 轮插件启用依赖安装国际线超时失败；'
            '空 = 基础 compose 默认 pypi.org）',
            default='https://mirrors.aliyun.com/pypi/simple/', group='stack')
    reg.add('plugin_prewarm_timeout_sec', k.INT,
            '插件隔离依赖预热超时预算（秒；0 = 禁用。产品插件 venv 安装固定 '
            '600s 预算且 --no-cache-dir 冷装全量重下，慢链路上新栈首次启用必'
            '超时——真实事件 20261215-191047 轮启用 615218ms 失败；预热把产品'
            '启用收敛到 satisfied 跳过分支，预热自身失败不阻断启用）',
            default=1800, group='stack')

    # ── 安装配置（栈内连接参数）─────────────────────────────────
    reg.add('install_db_host', k.STR, '安装配置：数据库 host（栈内服务名）', default='postgres', group='install')
    reg.add('install_db_port', k.INT, '安装配置：数据库端口', default=5432, group='install')
    reg.add('install_db_user', k.STR, '安装配置：数据库用户', default='Tenon', group='install')
    reg.add('install_db_password', k.PASSWORD, '安装配置：数据库口令', default='Tenon', group='install')
    reg.add('install_db_name', k.STR, '安装配置：数据库名', default='sm_sys_data', group='install')
    reg.add('install_redis_host', k.STR, '安装配置：Redis host', default='redis', group='install')
    reg.add('install_redis_port', k.INT, '安装配置：Redis 端口', default=6379, group='install')
    reg.add('install_s3_endpoint', k.STR, '安装配置：S3 端点（栈内）', default='rustfs:9000', group='install')
    reg.add('install_s3_access_key', k.STR, '安装配置：S3 access key', default='Tenon', group='install')
    reg.add('install_s3_secret_key', k.SECRET, '安装配置：S3 secret key', default='Tenon123456', group='install')
    reg.add('install_s3_bucket', k.STR, '安装配置：S3 bucket', default='file-distribution', group='install')
    reg.add('install_tdengine_url', k.STR, '安装配置：TDengine REST 端点', default='http://tdengine:6041', group='install')
    reg.add('install_tdengine_user', k.STR, '安装配置：TDengine 用户', default='root', group='install')
    reg.add('install_tdengine_password', k.PASSWORD, '安装配置：TDengine 口令', default='taosdata', group='install')
    reg.add('install_tdengine_db', k.STR, '安装配置：TDengine 库名', default='tenon', group='install')
    reg.add('install_site_name', k.STR, '安装配置：站点名', default='Tenon 验收', group='install')
    reg.add('plugins_to_enable', k.STR, '待启用插件 ID 清单（逗号分隔，由 profile/CLI 提供）',
            default='', group='install')
    # 插件测试开关：JSON 对象（插件 ID → 设置对象），安装/插件启用后逐项应用。
    # 内置认证适配器（图形验证码）由安装流程自动启用，其 skip_verification 测试
    # 开关（供自动化与本地联调）默认打开，否则登录错误口令测试会触发验证码墙
    # 阻塞后续浏览器用例；需要验收验证码流程本身时用 --param 覆盖为 '{}'
    reg.add('plugin_test_settings', k.STR, '插件测试开关（JSON：插件 ID → 设置对象）',
            default='{"captcha-traditional": {"skip_verification": true}}',
            group='install')
    # 对外可达地址（探测本机 LAN IP；远端节点/预签名公共端点依赖它）
    reg.add('external_ip', k.STR, '本机对外可达 IP（探测 en0；无外网需求时可 127.0.0.1）',
            discovery='external_ip', group='install')
    reg.add('s3_public_endpoint', k.STR, 'S3 预签名公共端点（派生：external_ip:port_s3）',
            depends_on=('external_ip', 'port_s3'), derive=_s3_public_endpoint, group='install')
    reg.add('gateway_mtls_local', k.STR, '本地点位节点网关 mTLS 端点（派生）',
            depends_on=('port_gateway_mtls',), derive=_gateway_mtls_local, group='install')
    reg.add('gateway_mtls_external', k.STR, '远端节点网关 mTLS 端点（派生）',
            depends_on=('external_ip', 'port_gateway_mtls'), derive=_gateway_mtls_external, group='install')
    reg.add('panel_external_url', k.STR, '远端节点可达的面板 API 地址（派生，无端口后缀）',
            depends_on=('external_ip', 'port_panel'), derive=_panel_external_url, group='install')
    # 宿主侧直连数据库（探测 TOTP / 旁路核验；经宿主端口访问栈内 PG）
    reg.add('db_access_host', k.STR, '宿主侧数据库 host（派生：127.0.0.1）',
            depends_on=(), derive=_db_access_host, group='install')
    reg.add('db_access_port', k.INT, '宿主侧数据库端口（派生：port_pg）',
            depends_on=('port_pg',), derive=_db_access_port, group='install')
    reg.add('db_access_user', k.STR, '宿主侧数据库用户（派生）',
            depends_on=('install_db_user',), derive=_db_access_user, group='install')
    reg.add('db_access_password', k.PASSWORD, '宿主侧数据库口令（派生）',
            depends_on=('install_db_password',), derive=_db_access_password, group='install')
    reg.add('db_access_name', k.STR, '宿主侧数据库名（派生）',
            depends_on=('install_db_name',), derive=_db_access_name, group='install')

    # ── 节点 ─────────────────────────────────────────────────────
    reg.add('node_cpu_name', k.STR, 'CPU 节点名称', default='cpu-node-mac', group='nodes')
    reg.add('node_cpu_mode', k.STR, 'CPU 节点接入方式：local=Mac 本地进程，none=不接',
            default='local', choices=('local', 'none'), group='nodes')
    reg.add('node_cpu_run_dir', k.STR, 'CPU 节点运行目录（派生：/tmp/<run>/node-run）',
            depends_on=('run_name',), derive=_node_cpu_run_dir, group='nodes')
    reg.add('node_python', k.STR, 'CPU 节点 Python 解释器（node venv 或系统 python3）',
            default='python3', group='nodes')
    reg.add('node_gpu_mode', k.STR, 'GPU 节点接入方式：ssh=远程容器，none=不接',
            default='none', choices=('ssh', 'none'), group='nodes')
    reg.add('node_gpu_name', k.STR, 'GPU 节点名称', default='gpu-node-p4', group='nodes')
    reg.add('node_gpu_ssh', k.STR, 'GPU 机 SSH 目标（user@host；ssh 模式必填，不设默认）',
            group='nodes')
    reg.add('node_gpu_dir', k.STR, 'GPU 机节点数据目录（派生：/var/tmp/<run>-gpu）',
            depends_on=('run_name',), derive=_node_gpu_dir, group='nodes')
    reg.add('node_gpu_device_index', k.STR, 'GPU 设备索引（--gpus device=N，只挂该卡）', default='0', group='nodes')
    reg.add('node_safe_flags', k.STR, '训练节点 [safe] 开关（k=v 逗号分隔；默认为验收会话实证全量集）',
            default=('execute_command=true,connect_terminal=true,download_file=true,'
                     'process_list=true,process_kill=true,load_plugins=true,'
                     'load_plugin_dependencies=true,file_manager=true,'
                     'file_manager_read=true,file_manager_write=true,'
                     'file_manager_delete=true,file_manager_chmod=true,'
                     'file_manager_upload=true,docker_manager=true,'
                     'docker_image_manage=true,docker_container_manage=true,'
                     'docker_network_manage=true,docker_volume_manage=true,'
                     'docker_compose_manage=true,gpu_health_collect=true,'
                     'storage_inventory=true'), group='nodes')

    # ── 面板内资源（探测自动填充）────────────────────────────────
    # 探测函数读取的参数必须全部声明为 depends_on：解析按拓扑序进行，
    # 探测执行时视图只含已解析参数。缺边会让探测早于其依赖（如
    # panel_api_url 派生）执行而「缺少依赖」——run 层回灌含派生值时
    # 曾掩盖此序（run_state_snapshot 剔除派生值后暴露）
    reg.add('node_cpu_uuid', k.STR, 'CPU 节点 UUID（面板按名称探测）',
            discovery='node_cpu',
            depends_on=('panel_api_url', 'admin_username', 'admin_password',
                        'node_cpu_name'), group='discovered')
    reg.add('node_gpu_uuid', k.STR, 'GPU 节点 UUID（面板按名称探测）',
            discovery='node_gpu',
            depends_on=('panel_api_url', 'admin_username', 'admin_password',
                        'node_gpu_name'), group='discovered')
    reg.add('admin_user_id', k.INT, '管理员用户 ID（登录探测）',
            discovery='admin_identity',
            depends_on=('panel_api_url', 'admin_username', 'admin_password'),
            group='discovered')
    reg.add('install_state', k.STR, '安装状态（探测 /api/install/state）',
            discovery='install_state', depends_on=('panel_api_url',),
            choices=('installed', 'uninstalled'), group='discovered')
    reg.add('totp_secret', k.SECRET, 'admin TOTP 种子（guard step_up/浏览器 2FA 用，数据库探测）',
            discovery='totp_secret',
            depends_on=('db_access_host', 'db_access_port', 'db_access_user',
                        'db_access_password', 'db_access_name', 'port_pg',
                        'install_db_host', 'install_db_user',
                        'install_db_password', 'install_db_name'),
            group='discovered')

    # ── 外部服务（可选，缺省跳过依赖步骤）────────────────────────
    reg.add('cvat_base_url', k.STR, 'CVAT 服务地址（training-cvat 验收需要）', group='external')
    reg.add('cvat_token', k.SECRET, 'CVAT API key', group='external')
    reg.add('cvat_project_name', k.STR, 'CVAT 导入源 Project 名', group='external')
    reg.add('cvat_task_name', k.STR, 'CVAT 导入源 Task 名', group='external')
    reg.add('cvat_template_name', k.STR, 'CVAT 模板名（Ultralytics YOLO Detection）',
            default='Ultralytics YOLO Detection', group='external')
    reg.add('llm_base_url', k.STR, 'LLM OpenAI 兼容端点（LLM 功能验收需要）', group='external')
    reg.add('llm_api_key', k.SECRET, 'LLM API key', group='external')
    reg.add('llm_model', k.STR, 'LLM 模型名', group='external')

    # ── 训练素材（真实训练 E2E 需要）─────────────────────────────
    reg.add('asset_coco128_dir', k.STR, 'coco128 数据集目录（真实训练 E2E）', group='assets')
    reg.add('asset_code_zip', k.STR, '代码 zip 夹具路径（代码上传 E2E）', group='assets')
    reg.add('asset_rl_code_dir', k.STR, 'RL 代码目录（venv 真实训练）', group='assets')
    reg.add('asset_yolo_model', k.STR, 'yolov8n.pt 权重路径', group='assets')
    reg.add('training_image_docker', k.STR, 'Docker 训练镜像（docker runner 预设用）', group='assets')
    reg.add('training_image_cpu', k.STR, 'CPU venv 训练镜像/wheel 来源', group='assets')
    reg.add('training_experiment_id', k.STR,
            '训练实验 UUID（提交页契约验收用；缺失时该阶段 SKIP）', group='assets')

    # ── 浏览器 ───────────────────────────────────────────────────
    reg.add('browser_headless', k.BOOL,
            '浏览器是否无头运行（默认无头；需人工旁观/调试时 '
            '--param browser_headless=false）', default=True, group='browser')
    reg.add('browser_viewport', k.STR, '浏览器视口（宽x高）', default='1600x1200', group='browser')
    reg.add('browser_timeout_ms', k.INT, '浏览器默认超时（毫秒）', default=30000, group='browser')

    # ── 运行控制 ─────────────────────────────────────────────────
    reg.add('suite', k.STR, '要执行的验收套件（见 runner 注册表）', group='run')
    reg.add('steps', k.STR, '逗号分隔的步骤 ID（覆盖 suite）', group='run')
    reg.add('fail_fast', k.BOOL, '首个失败即停止', default=False, group='run')
    reg.add('keep_on_failure', k.BOOL, '失败时保留运行现场（不回收本轮资源）', default=False, group='run')
    reg.add('report_dir', k.STR,
            '报告目录（缺省 records_root/runs/<run_name>/<时间戳>，持久记录层）',
            group='run')
    return reg


def default_profile_values(profile: str) -> dict[str, Any]:
    """内置 profile 默认值（YAML profile 与 env/CLI 可覆盖）。"""
    if profile == 'dev':
        return {
            'port_nginx': 8000,
            'port_panel': 8000,
            'node_cpu_mode': 'none',
            'node_gpu_mode': 'none',
        }
    return {}


def build_sources(
    registry: ParamRegistry,
    profile_path: str | None = None,
    cli_params: Mapping[str, str] | None = None,
    run_state: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
    suite_params: Mapping[str, Any] | None = None,
) -> SourceStack:
    """按优先级组装取值来源（suite 层最低：suite < profile < env < cli < run）。

    套件级 ``params:`` 是机器可读的套件数据，未知参数名立即报错
    （fail-fast）——profile/env 层的未知键沿用「忽略」约定，但套件
    声明写错键名若被静默忽略，会退化成「干净栈上套件无声失败」
    （真实事件：training-core 套件未带 plugins_to_enable，
    5 例全等页面 heading 超时）。
    """
    from src.acceptance.params import env_sources, load_profile

    if suite_params:
        unknown = [name for name in suite_params if name not in registry.names()]
        if unknown:
            raise ParamError(
                f'套件 params 含未注册参数：{", ".join(sorted(unknown))}')
    profile_data: dict[str, Any] = {}
    profile_name = 'test-stack'
    if cli_params and 'profile' in cli_params:
        profile_name = str(cli_params['profile'])
    elif env and 'ACCEPTANCE_PROFILE' in (env or {}):
        profile_name = str(env['ACCEPTANCE_PROFILE'])
    profile_data.update(default_profile_values(profile_name))
    if profile_path:
        profile_data.update(load_profile(profile_path))
    return SourceStack(
        suite=dict(suite_params or {}),
        profile=profile_data,
        env=env_sources(registry, env),
        cli=dict(cli_params or {}),
        run=dict(run_state or {}),
    )


def resolve_all(
    registry: ParamRegistry | None = None,
    profile_path: str | None = None,
    cli_params: Mapping[str, str] | None = None,
    run_state: Mapping[str, Any] | None = None,
    probes: Mapping[str, Callable[[Any], Any]] | None = None,
    require_discovery: tuple[str, ...] = (),
    env: Mapping[str, str] | None = None,
    suite_params: Mapping[str, Any] | None = None,
) -> ResolvedParams:
    """一站式解析入口（供 CLI/步骤/测试共用）。"""
    reg = registry or build_default_registry()
    return resolve(reg, build_sources(reg, profile_path, cli_params, run_state, env,
                                      suite_params),
                   probes=probes, require_discovery=require_discovery)
