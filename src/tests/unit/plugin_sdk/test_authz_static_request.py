from types import SimpleNamespace

import pytest

from src.plugin_sdk.authz import _extract_param_from_call, _require_ctx_authz


def test_request_static_container_precedence_and_lazy_access():
    class Request:
        validated_data = {"node_uuid": "first"}

        @property
        def data(self):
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
    assert _extract_param_from_call((request_obj,), {}, "node_uuid") == "next"


def test_authz_context_fails_closed_and_preserves_bound_context():
    ctx = SimpleNamespace(authz=object(), nodes=[])
    assert _require_ctx_authz((ctx,), {}) is ctx.authz
    assert _require_ctx_authz((SimpleNamespace(ctx=ctx),), {}) is ctx.authz
    assert _require_ctx_authz((SimpleNamespace(context=ctx),), {}) is ctx.authz
    with pytest.raises(PermissionError):
        _require_ctx_authz((SimpleNamespace(),), {})
    with pytest.raises(PermissionError):
        _require_ctx_authz((), {"context": SimpleNamespace()})
