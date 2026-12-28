"""site_watch 审计动作声明/写入一致性回归测试。

背景（2026-11 断链审计）：
- 10 个审计动作历史用**中文字面量**当 action id（如 "创建站点"），且其中
  4 个（告警规则 3 个 + 维护窗口 1 个）只有写入点、**从未声明**，落宿主
  "未注册动作降级写入"路径；
- 4 处写操作漏审计：探测状态/证书标记翻转、删站点级联删端点、删端点
  级联删告警规则。

修复口径：全部改为 ``site_watch.*`` 英文命名空间，声明与写入一一对应；
4 处漏记补齐。本测试锁定该契约。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

BACKEND_INIT = Path(__file__).resolve().parents[1] / "backend" / "__init__.py"

EXPECTED_ACTIONS = frozenset(
    {
        "site_watch.site.create",
        "site_watch.site.update",
        "site_watch.site.delete",
        "site_watch.endpoint.create",
        "site_watch.endpoint.update",
        "site_watch.endpoint.delete",
        "site_watch.alert_rule.create",
        "site_watch.alert_rule.update",
        "site_watch.alert_rule.delete",
        "site_watch.maintenance_window.toggle",
        "site_watch.probe.batch",
    }
)

_CJK = re.compile(r"[\u4e00-\u9fff]")


def _source() -> str:
    """读取插件后端源码文本，供静态断言使用。

    Returns:
        ``backend/__init__.py`` 的完整源码。
    """
    return BACKEND_INIT.read_text(encoding="utf-8")


def test_all_expected_actions_are_declared():
    """11 个审计动作必须全部通过 @plugin.audit_action 声明。"""

    source = _source()
    declared = set(re.findall(r'@plugin\.audit_action\(\s*\n?\s*"(site_watch\.[a-z_.]+)"', source))
    # 单行形式（无换行）也要命中
    declared |= set(re.findall(r'@plugin\.audit_action\("(site_watch\.[a-z_.]+)"', source))

    missing = EXPECTED_ACTIONS - declared
    assert not missing, f"以下审计动作未声明: {sorted(missing)}"


def test_audit_action_ids_are_english_namespaced():
    """审计 action id 与 module 名不得使用中文字面量。

    历史实现把 "创建站点" 之类展示文案直接当 action id，其它语言环境下
    筛选/统计口径无法本地化，且与宿主注册表命名约定（module.action）不符。
    """

    source = _source()
    for literal in re.findall(r'@plugin\.audit_action\(\s*\n?\s*"([^"]+)"', source):
        assert not _CJK.search(literal), f"审计 action id 含中文: {literal!r}"
    for module in re.findall(r'@plugin\.audit_action\((?:[^)]*?)module="([^"]+)"', source, re.S):
        assert not _CJK.search(module), f"审计 module 名含中文: {module!r}"


def test_every_declared_action_has_a_write_site():
    """每个声明的 action 都必须在代码里有实际写入点（声明即执行）。"""

    source = _source()
    write_sites = set(re.findall(r'_audit\(\s*\n?\s*ctx,\s*\n?\s*"(site_watch\.[a-z_.]+)"', source))
    write_sites |= set(re.findall(r'_audit\(ctx,\s*"(site_watch\.[a-z_.]+)"', source))

    declared_no_write = EXPECTED_ACTIONS - write_sites
    assert not declared_no_write, (
        f"以下审计动作已声明但无任何写入点: {sorted(declared_no_write)}"
    )


def test_no_legacy_chinese_audit_write_sites():
    """不得残留以中文 action 名调用 _audit 的历史写法。"""

    source = _source()
    legacy = re.findall(r'_audit\(ctx,\s*"([^"]*[\u4e00-\u9fff][^"]*)"', source)
    assert not legacy, f"残留中文审计写入点: {legacy}"


def test_audit_module_name_is_english():
    """审计模块命名契约：声明不传 module，写入传空串，两侧归一到同一命名空间。

    宿主把插件审计模块归一为 ``插件:<plugin_id>[/<module>]``：声明侧省略
    module 与写入侧传空串都会落到 ``插件:site_watch``；若两侧不一致（如
    声明 "site_watch"、写入空串），宿主判定「未注册审计项」并拒绝写入，
    审计会静默丢失（本轮 Docker 验收实测到该故障）。
    """

    source = _source()
    # 写入侧传空串（与声明缺省一致）
    assert 'ctx.audit.write(actor["id"], action, "", str(detail)[:500])' in source
    # 声明侧不得再指定 module（否则归一成 插件:site_watch/site_watch）
    assert 'module="site_watch"' not in source
    assert 'module="站点观测"' not in source


def test_cascade_deletes_emit_individual_audits():
    """级联删除必须逐个留审计（删站点→端点、删端点→告警规则）。"""

    source = _source()
    # 级联审计写在父删除记录之前，故取 site.delete 写入点前的一段
    site_delete_index = source.index('_audit(ctx, "site_watch.site.delete"')
    assert "cascade of site" in source[max(0, site_delete_index - 1500):site_delete_index]
    # 删端点循环里应出现规则删除审计
    assert "cascade of endpoint" in source
