from contextvars import ContextVar


request_id_var = ContextVar("request_id", default="-")
request_path_var = ContextVar("request_path", default="-")
request_user_var = ContextVar("request_user", default="-")


def set_request_context(request_id: str = "-", path: str = "-", user: str = "-"):
    return {
        "request_id": request_id_var.set(request_id or "-"),
        "path": request_path_var.set(path or "-"),
        "user": request_user_var.set(user or "-"),
    }


def reset_request_context(tokens: dict | None):
    if not tokens:
        return
    request_id_var.reset(tokens["request_id"])
    request_path_var.reset(tokens["path"])
    request_user_var.reset(tokens["user"])


def get_request_context() -> dict:
    return {
        "request_id": request_id_var.get() or "-",
        "path": request_path_var.get() or "-",
        "user": request_user_var.get() or "-",
    }
