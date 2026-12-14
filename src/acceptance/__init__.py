"""统一验收框架（acceptance）。

把历史验收会话中散落的一次性脚本（API 流、浏览器自动化、节点接线、栈运维）
收敛为可重复调用的内置能力：

- :mod:`src.acceptance.params` —— 统一参数管理：声明式参数注册表、多源合并
  （profile < env < CLI < 运行态回写）、派生联动与严格校验；
- :mod:`src.acceptance.discover` —— 环境探测与自动填充：对真实面板/节点/外部
  服务做有界探测，把发现的值按来源记入运行态；
- :mod:`src.acceptance.panel` —— 面板 API 客户端（PQC 登录、JWT、统一响应壳、
  2FA/TOTP、guard 确认）；
- :mod:`src.acceptance.stack` —— 测试栈生命周期（端口自动分配、compose 生成、
  镜像构建、无头安装、插件启用审批闭环、按回执回收）；
- :mod:`src.acceptance.nodeops` —— 训练节点接线（本地进程 / SSH 容器、
  mTLS config.toml、bootstrap token、按回执清理）；
- :mod:`src.acceptance.evidence` —— 运行目录、日志、截图与统一报告；
- :mod:`src.acceptance.runner` —— 步骤/套件注册与执行（显式冻结注册表、
  按能力跳过、失败隔离、资源台账）；
- :mod:`src.acceptance.cli` —— 命令行入口（``python3 -m src.acceptance``
  或 ``python3 manage.py acceptance``）。

宿主侧只持有中性能力；培训域验收步骤位于 training 插件目录并消费本框架
解析出的参数。私有凭据只落运行目录（0600），不进入 profile 之外的提交物。
"""

__all__ = ['__version__']

__version__ = '1.0.0'
