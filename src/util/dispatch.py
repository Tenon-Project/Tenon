from django.http import JsonResponse


def method_dispatch(**handlers):
    """根据 HTTP 请求方法将请求分发到对应的视图处理函数。

    用法：``method_dispatch(GET=list_view, POST=create_view)``。

    Args:
        **handlers: HTTP 方法名（如 ``GET``、``POST``）到视图函数的映射。

    Returns:
        按请求方法分发的 Django 视图函数；方法未允许时返回 405 JSON 响应。
    """
    def view(request, *args, **kwargs):
        """校验 HTTP 方法并转发调用对应的处理函数。

        Args:
            request: 入站 Django/DRF 请求对象。
            *args: 透传给目标视图的位置参数。
            **kwargs: 透传给目标视图的关键字参数。

        Returns:
            目标处理函数返回的响应，或 405 ``JsonResponse``。
        """
        handler = handlers.get(request.method)
        if handler is None:
            allowed = ', '.join(sorted(handlers.keys()))
            return JsonResponse(
                {"status": -1, "msg": f"Method not allowed. Allowed: {allowed}"},
                status=405,
            )
        return handler(request, *args, **kwargs)
    view.__name__ = '_'.join(f"{m}_{fn.__name__}" for m, fn in handlers.items())
    return view
