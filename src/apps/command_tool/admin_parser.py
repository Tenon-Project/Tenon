from __future__ import annotations

import argparse


def _add_json_output_argument(parser: argparse.ArgumentParser, *, preserve_existing: bool = False) -> None:
    """在参数解析器上注册 ``--json`` 输出标志。

    Args:
        parser: 目标参数解析器。
        preserve_existing: 为 True 时默认设为 ``argparse.SUPPRESS``，避免子解析器覆盖父级 ``--json`` 值。
    """
    kwargs = {"action": "store_true", "help": "以 JSON 格式输出结果"}
    if preserve_existing:
        kwargs["default"] = argparse.SUPPRESS
    parser.add_argument("--json", **kwargs)


def _add_json_input_arguments(parser: argparse.ArgumentParser) -> None:
    """在解析器上注册 ``--input`` 与 ``--data`` JSON 输入参数。

    Args:
        parser: 目标参数解析器。
    """
    parser.add_argument("--input", dest="input_path", help="JSON 文件路径，'-' 表示从标准输入读取")
    parser.add_argument("--data", dest="data", help="直接传入 JSON 字符串")


def _add_search_argument(parser: argparse.ArgumentParser) -> None:
    """在解析器上注册 ``--search`` 关键字过滤参数。

    Args:
        parser: 目标参数解析器。
    """
    parser.add_argument("--search", default="", help="搜索关键字")


def _add_yes_argument(parser: argparse.ArgumentParser) -> None:
    """在解析器上注册 ``--yes`` 确认标志。

    Args:
        parser: 目标参数解析器。
    """
    parser.add_argument("--yes", action="store_true", help="确认执行删除或重置操作")


def _add_optional_bool_argument(parser: argparse.ArgumentParser, *names: str, help: str) -> None:
    """注册可选布尔参数，仅传标志名时默认取值为 ``'true'``。

    Args:
        parser: 目标参数解析器。
        *names: 参数标志名列表。
        help: 参数帮助说明文本。
    """
    parser.add_argument(*names, nargs="?", const="true", default=None, help=help)


def _add_role_ref_arguments(parser: argparse.ArgumentParser) -> None:
    """注册互斥的 ``--id`` 与 ``--key`` 角色定位参数。

    Args:
        parser: 目标参数解析器。
    """
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--id", type=int, help="对象 ID")
    group.add_argument("--key", help="对象键")


def _add_user_ref_arguments(parser: argparse.ArgumentParser) -> None:
    """注册互斥的 ``--id`` 与 ``--username`` 用户定位参数。

    Args:
        parser: 目标参数解析器。
    """
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--id", type=int, help="用户 ID")
    group.add_argument("--username", help="用户名")


def _add_role_create_arguments(parser: argparse.ArgumentParser) -> None:
    """注册 ``roles create`` 子命令参数。

    Args:
        parser: 目标参数解析器。
    """
    parser.add_argument("name", nargs="?", help="角色名")
    parser.add_argument("--name", dest="name_flag", help="角色名")
    parser.add_argument("--key", help="角色键，不传则自动从角色名推导")
    parser.add_argument("--name-key", dest="name_key", help="角色名 i18n 键")
    _add_optional_bool_argument(parser, "--disable", help="是否禁用，支持 true/false，不传默认 false")
    parser.add_argument("--permissions", nargs="+", help="权限编码列表")


def _add_role_update_arguments(parser: argparse.ArgumentParser) -> None:
    """注册 ``roles update`` 子命令参数。

    Args:
        parser: 目标参数解析器。
    """
    parser.add_argument("--name", dest="name", help="更新后的角色名")
    parser.add_argument("--name-key", dest="name_key", help="更新后的角色名 i18n 键")
    _add_optional_bool_argument(parser, "--disable", help="是否禁用，支持 true/false")
    parser.add_argument("--permissions", nargs="+", help="权限编码列表")


def build_admin_parser(parser: argparse.ArgumentParser) -> None:
    """向参数解析器注册管理 CLI 的全部资源子命令。

    Args:
        parser: ``admin`` 管理命令的根参数解析器。
    """
    _add_json_output_argument(parser)
    parser.add_argument("--dry-run", action="store_true", dest="dry_run", help="仅校验并预览，不写入数据库")
    parser.add_argument("--yes", action="store_true", help="确认执行删除或重置操作")

    subparsers = parser.add_subparsers(dest="resource", required=True)

    settings_parser = subparsers.add_parser("settings", help="系统设置")
    _add_json_output_argument(settings_parser, preserve_existing=True)
    settings_sub = settings_parser.add_subparsers(dest="action", required=True)
    settings_get = settings_sub.add_parser("get", help="查看当前设置")
    _add_json_output_argument(settings_get, preserve_existing=True)
    settings_schema = settings_sub.add_parser("schema", help="查看设置 schema")
    _add_json_output_argument(settings_schema, preserve_existing=True)
    settings_set = settings_sub.add_parser("set", help="修改设置")
    _add_json_output_argument(settings_set, preserve_existing=True)
    _add_json_input_arguments(settings_set)

    permissions_parser = subparsers.add_parser("permissions", help="权限同步与检查")
    _add_json_output_argument(permissions_parser, preserve_existing=True)
    permissions_sub = permissions_parser.add_subparsers(dest="action", required=True)
    permissions_validate = permissions_sub.add_parser("validate", help="校验模块清单")
    _add_json_output_argument(permissions_validate, preserve_existing=True)
    permissions_sync = permissions_sub.add_parser("sync", help="同步权限表")
    _add_json_output_argument(permissions_sync, preserve_existing=True)
    permissions_list = permissions_sub.add_parser("list", help="列出权限")
    _add_json_output_argument(permissions_list, preserve_existing=True)
    _add_search_argument(permissions_list)

    roles_parser = subparsers.add_parser("roles", help="角色管理")
    _add_json_output_argument(roles_parser, preserve_existing=True)
    roles_sub = roles_parser.add_subparsers(dest="action", required=True)
    roles_list = roles_sub.add_parser("list", help="列出角色")
    _add_json_output_argument(roles_list, preserve_existing=True)
    _add_search_argument(roles_list)
    roles_get = roles_sub.add_parser("get", help="查看角色")
    _add_json_output_argument(roles_get, preserve_existing=True)
    _add_role_ref_arguments(roles_get)
    roles_create = roles_sub.add_parser("create", help="创建角色")
    _add_json_output_argument(roles_create, preserve_existing=True)
    _add_role_create_arguments(roles_create)
    _add_json_input_arguments(roles_create)
    roles_update = roles_sub.add_parser("update", help="更新角色")
    _add_json_output_argument(roles_update, preserve_existing=True)
    _add_role_ref_arguments(roles_update)
    _add_role_update_arguments(roles_update)
    _add_json_input_arguments(roles_update)
    roles_delete = roles_sub.add_parser("delete", help="删除角色")
    _add_json_output_argument(roles_delete, preserve_existing=True)
    _add_role_ref_arguments(roles_delete)
    _add_yes_argument(roles_delete)
    roles_delete.add_argument("--force", action="store_true", help="级联删除，同时移除关联的用户角色分配")
    roles_grant = roles_sub.add_parser("grant", help="为角色授权")
    _add_json_output_argument(roles_grant, preserve_existing=True)
    _add_role_ref_arguments(roles_grant)
    roles_grant.add_argument("--permissions", nargs="+", required=True, help="权限编码列表")
    roles_revoke = roles_sub.add_parser("revoke", help="撤销角色权限")
    _add_json_output_argument(roles_revoke, preserve_existing=True)
    _add_role_ref_arguments(roles_revoke)
    roles_revoke.add_argument("--permissions", nargs="+", required=True, help="权限编码列表")

    users_parser = subparsers.add_parser("users", help="用户管理")
    _add_json_output_argument(users_parser, preserve_existing=True)
    users_sub = users_parser.add_subparsers(dest="action", required=True)
    users_list = users_sub.add_parser("list", help="列出用户")
    _add_json_output_argument(users_list, preserve_existing=True)
    _add_search_argument(users_list)
    users_get = users_sub.add_parser("get", help="查看用户")
    _add_json_output_argument(users_get, preserve_existing=True)
    _add_user_ref_arguments(users_get)
    users_create = users_sub.add_parser("create", help="创建用户")
    _add_json_output_argument(users_create, preserve_existing=True)
    users_create.add_argument("username", nargs="?", help="用户名")
    _add_json_input_arguments(users_create)
    users_create.add_argument("-p", "--password", help="密码")
    users_create.add_argument("--real-name", dest="real_name", help="真实姓名")
    users_create.add_argument("--email", help="邮箱")
    _add_optional_bool_argument(users_create, "--disable", help="是否禁用，支持 true/false，不传默认 false")
    users_create.add_argument("--max-login-devices", dest="max_login_devices", type=int, help="同时登录设备上限")
    users_create.add_argument("--role", help="默认角色，支持角色 ID 或 key")
    users_update = users_sub.add_parser("update", help="更新用户")
    _add_json_output_argument(users_update, preserve_existing=True)
    _add_user_ref_arguments(users_update)
    _add_json_input_arguments(users_update)
    users_update.add_argument("--user-name", dest="user_name", help="更新后的用户名")
    users_update.add_argument("--real-name", dest="real_name", help="更新后的真实姓名")
    users_update.add_argument("--email", help="更新后的邮箱")
    users_update.add_argument("-p", "--password", help="更新后的密码")
    _add_optional_bool_argument(users_update, "--disable", help="是否禁用，支持 true/false")
    users_update.add_argument("--max-login-devices", dest="max_login_devices", type=int, help="同时登录设备上限")
    users_update.add_argument("--role", help="更新角色，支持角色 ID 或 key")
    users_set_password = users_sub.add_parser("set-password", help="重置用户密码")
    _add_json_output_argument(users_set_password, preserve_existing=True)
    _add_user_ref_arguments(users_set_password)
    users_set_password.add_argument("--password", required=True, help="新密码")
    users_assign_role = users_sub.add_parser("assign-role", help="分配用户角色")
    _add_json_output_argument(users_assign_role, preserve_existing=True)
    _add_user_ref_arguments(users_assign_role)
    users_assign_role.add_argument("--role", required=True, help="角色 ID 或 key")
    users_revoke_role = users_sub.add_parser("revoke-role", help="撤销用户角色")
    _add_json_output_argument(users_revoke_role, preserve_existing=True)
    _add_user_ref_arguments(users_revoke_role)
    users_revoke_role.add_argument("--role", required=True, help="角色 ID 或 key")
    users_delete = users_sub.add_parser("delete", help="删除用户")
    _add_json_output_argument(users_delete, preserve_existing=True)
    _add_user_ref_arguments(users_delete)
    _add_yes_argument(users_delete)

    nodes_parser = subparsers.add_parser("nodes", help="节点管理")
    _add_json_output_argument(nodes_parser, preserve_existing=True)
    nodes_sub = nodes_parser.add_subparsers(dest="action", required=True)
    nodes_list = nodes_sub.add_parser("list", help="列出节点")
    _add_json_output_argument(nodes_list, preserve_existing=True)
    _add_search_argument(nodes_list)
    nodes_get = nodes_sub.add_parser("get", help="查看节点")
    _add_json_output_argument(nodes_get, preserve_existing=True)
    nodes_get.add_argument("--uuid", required=True, help="节点 UUID")
    nodes_create = nodes_sub.add_parser("create", help="创建节点")
    _add_json_output_argument(nodes_create, preserve_existing=True)
    _add_json_input_arguments(nodes_create)
    nodes_update = nodes_sub.add_parser("update", help="更新节点")
    _add_json_output_argument(nodes_update, preserve_existing=True)
    nodes_update.add_argument("--uuid", required=True, help="节点 UUID")
    _add_json_input_arguments(nodes_update)
    nodes_delete = nodes_sub.add_parser("delete", help="删除节点")
    _add_json_output_argument(nodes_delete, preserve_existing=True)
    nodes_delete.add_argument("--uuid", required=True, help="节点 UUID")
    _add_yes_argument(nodes_delete)
    nodes_reset = nodes_sub.add_parser("reset-token", help="重置节点 Token")
    _add_json_output_argument(nodes_reset, preserve_existing=True)
    nodes_reset.add_argument("--uuid", required=True, help="节点 UUID")
    _add_yes_argument(nodes_reset)
