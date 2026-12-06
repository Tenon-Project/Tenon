from django.http import JsonResponse


def method_dispatch(**handlers):
    """
    根据HTTP请求方法分发到对应的处理函数。
    用法: method_dispatch(GET=list_view, POST=create_view)
    """
    def view(request, *args, **kwargs):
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
