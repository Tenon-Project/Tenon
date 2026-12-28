"""plugin_sdk authz 静态参数提取与上下文裁决的单元测试。"""
from types import SimpleNamespace

import pytest

from src.plugin_sdk.authz import _extract_param_from_call, _require_ctx_authz


def test_request_static_container_precedence_and_lazy_access():
    """validated_data 优先于后续容器，且后面的容器不被提前访问。"""
    class Request:
        """validated_data 命中后禁止触碰 data 的探测请求。"""

        validated_data = {"node_uuid": "first"}

        @property
        def data(self):
            """任何访问都视为越级读取并让用例失败。"""
            pytest.fail("later request containers must not be accessed")

    assert _extract_param_from_call((Request(),), {}, "node_uuid") == "first"
    assert _extract_param_from_call((Request(),), {"node_uuid": "kwarg"}, "node_uuid") == "kwarg"


@pytest.mark.parametrize("request_obj", [
    SimpleNamespace(data={"node_uuid": "next"}),
    SimpleNamespace(query_params={"node_uuid": "next"}),
    SimpleNamespace(GET={"node_uuid": "next"}),
    SimpleNamespace(body=b'{"node_uuid":"next"}'),
])
def test_all_declared_request_shapes(request_obj):
    """data/query_params/GET/body 四种声明形态都能提取目标参数。"""
    assert _extract_param_from_call((request_obj,), {}, "node_uuid") == "next"


def test_authz_context_fails_closed_and_preserves_bound_context():
    """多形态上下文均返回绑定的 authz；无法绑定时拒绝执行。"""
    ctx = SimpleNamespace(authz=object(), nodes=[])
    assert _require_ctx_authz((ctx,), {}) is ctx.authz
    assert _require_ctx_authz((SimpleNamespace(ctx=ctx),), {}) is ctx.authz
    assert _require_ctx_authz((SimpleNamespace(context=ctx),), {}) is ctx.authz
    with pytest.raises(PermissionError):
        _require_ctx_authz((SimpleNamespace(),), {})
    with pytest.raises(PermissionError):
        _require_ctx_authz((), {"context": SimpleNamespace()})
