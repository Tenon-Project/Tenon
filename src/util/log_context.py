from contextvars import ContextVar


request_id_var = ContextVar("request_id", default="-")
request_path_var = ContextVar("request_path", default="-")
request_user_var = ContextVar("request_user", default="-")


def set_request_context(request_id: str = "-", path: str = "-", user: str = "-"):
    """设置当前上下文的请求追踪字段并返回用于恢复的 token 字典。

    Args:
        request_id: 请求追踪 ID。
        path: 请求路径。
        user: 当前请求用户标识。

    Returns:
        包含三个 ``ContextVar.Token`` 的字典。
    """
    return {
        "request_id": request_id_var.set(request_id or "-"),
        "path": request_path_var.set(path or "-"),
        "user": request_user_var.set(user or "-"),
    }


def reset_request_context(tokens: dict | None):
    """使用先前保存的 token 字典恢复请求上下文变量。

    Args:
        tokens: ``set_request_context`` 返回的 token 字典，或 ``None``。
    """
    if not tokens:
        return
    request_id_var.reset(tokens["request_id"])
    request_path_var.reset(tokens["path"])
    request_user_var.reset(tokens["user"])


def get_request_context() -> dict:
    """读取当前上下文中的请求追踪字段。

    Returns:
        包含 ``request_id``、``path`` 与 ``user`` 的字典。
    """
    return {
        "request_id": request_id_var.get() or "-",
        "path": request_path_var.get() or "-",
        "user": request_user_var.get() or "-",
    }
