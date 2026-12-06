import json
from types import SimpleNamespace

from django.http import QueryDict
import pytest

from src.plugin_sdk import PluginService, parse_json, parse_json_list, parse_json_object
from src.plugin_sdk.request import (
    PaginationSpec,
    PluginRequest,
    PluginRequestIdentity,
    RequestLoadJson,
    RequestLoadQuery,
    getClientIp,
    load_request,
)
from src.plugin_sdk.params import normalize_language, parse_choice, parse_csv, parse_list, parse_positive_int, parse_text
from src.plugin_sdk.request_utils import (
    get_node_uuid,
    get_request_identity,
    get_user_id,
    get_username,
    is_node_request,
)
from src.util.jwtUtils import TokenPayload


def _jwt_payload(
    *,
    user_id: int,
    username: str,
    is_node: bool = False,
    node_uuid: str | None = None,
) -> TokenPayload:
    return TokenPayload(
        jti="test-token",
        user_id=user_id,
        username=username,
        token_type="access",
        is_node=is_node,
        node_uuid=node_uuid,
        iat=0,
        exp=0,
    )


def test_load_request_normalizes_get_query_identity_and_ip():
    request = SimpleNamespace(
        method="GET",
        GET={"page": "2", "lang": "zh-hans"},
        body=b"",
        jwt_payload=_jwt_payload(user_id=7, username="alice"),
        headers={"Accept-Language": "zh-CN"},
        META={"HTTP_X_FORWARDED_FOR": "10.0.0.1, 10.0.0.2"},
    )

    req = load_request(request)

    assert isinstance(req, PluginRequest)
    assert req.method == "GET"
    assert req.query_value("page") == "2"
    assert req.data_dict() == {"page": "2", "lang": "zh-hans"}
    assert req.body_dict() == {}
    assert req.user_id == 7
    assert req.username == "alice"
    assert req.actor_id == 7
    assert req.client_ip == "10.0.0.1"
    assert req.headers["Accept-Language"] == "zh-CN"
    assert getClientIp(req) == "10.0.0.1"
    assert RequestLoadQuery(req) == {"page": "2", "lang": "zh-hans"}
    assert RequestLoadJson(req) == {}
    assert get_request_identity(req) == PluginRequestIdentity(
        user_id=7,
        username="alice",
        is_node=False,
        node_uuid="",
    )
    assert get_user_id(req) == 7
    assert get_username(req) == "alice"
    assert is_node_request(req) is False
    assert get_node_uuid(req) is None


def test_load_request_defaults_client_ip_when_adapter_omits_meta():
    request = SimpleNamespace(
        method="POST",
        GET={},
        body=b'{"action":"create"}',
        jwt_payload=None,
        headers={"Content-Type": "application/json"},
    )

    req = load_request(request)

    assert req.client_ip is None
    assert req.body_dict() == {"action": "create"}


def test_load_request_defaults_headers_when_adapter_omits_wsgi_attributes():
    request = SimpleNamespace(
        method="POST",
        GET={},
        body=b'{"action":"create"}',
        jwt_payload=None,
    )

    req = load_request(request)

    assert req.headers == {}
    assert req.client_ip is None
    assert req.body_dict() == {"action": "create"}


def test_load_request_normalizes_post_body_and_node_identity():
    request = SimpleNamespace(
        method="POST",
        GET={"page": "3"},
        body=b'{"note":" hello ","count":3,"enabled":"true"}',
        jwt_payload=_jwt_payload(
            user_id=9,
            username="robot",
            is_node=True,
            node_uuid="node-1",
        ),
        headers={},
        META={"REMOTE_ADDR": "192.168.1.8"},
    )

    req = load_request(request)

    assert req.method == "POST"
    assert req.body_text("note") == "hello"
    assert req.body_value("missing", "fallback") == "fallback"
    assert req.data_dict() == {"note": " hello ", "count": 3, "enabled": "true"}
    assert req.query_dict() == {"page": "3"}
    assert req.value("count") == 3
    assert req.actor_id == "node:node-1"
    assert get_user_id(req) == "node:node-1"
    assert get_node_uuid(req) == "node-1"
    assert is_node_request(req) is True
    assert RequestLoadJson(req) == {"note": " hello ", "count": 3, "enabled": "true"}
    assert req.body_text("note") == "hello"
    assert req.body_int("count", minimum=1) == 3
    assert req.body_bool("enabled") is True


def test_request_load_json_accepts_mapping_body_from_internal_adapter():
    request = SimpleNamespace(body={"content": "run", "idempotency_key": "request-1"})

    assert RequestLoadJson(request) == {"content": "run", "idempotency_key": "request-1"}


def test_body_helpers_return_defaults_when_json_cannot_be_parsed():
    request = SimpleNamespace(
        method="POST",
        body=b"{invalid-json",
        GET={"page": "1"},
        jwt_payload=None,
        headers={},
        META={"REMOTE_ADDR": "127.0.0.1"},
    )

    req = load_request(request)

    assert req.body_dict() == {}
    assert req.body_value("note", "fallback") == "fallback"
    assert req.data_dict() == {}
    assert req.query_value("page") == "1"
    assert req.client_ip == "127.0.0.1"
    with pytest.raises(json.JSONDecodeError):
        RequestLoadJson(req)


def test_plugin_service_load_request_returns_the_same_wrapper():
    class SamplePlugin(PluginService):
        plugin_id = "sample"

    request = SimpleNamespace(
        method="GET",
        GET={"name": "hello"},
        body=b"",
        jwt_payload=_jwt_payload(user_id=1, username="tester"),
        headers={},
        META={"REMOTE_ADDR": "127.0.0.1"},
    )

    plugin = SamplePlugin()
    req = plugin.load_request(request)

    assert isinstance(req, PluginRequest)
    assert req.data_dict() == {"name": "hello"}
    assert req.user_id == 1


def test_load_request_typed_helpers_support_current_pagination_contract():
    request = SimpleNamespace(
        method="GET",
        GET={
            "page": "0",
            "pageSize": "250",
            "include_disabled": "yes",
            "thumbnail": "small",
            "lang": "zh-TW",
        },
        body=b"",
        jwt_payload=_jwt_payload(user_id=1, username="tester"),
        headers={},
        META={"REMOTE_ADDR": "127.0.0.1"},
    )

    req = load_request(request)
    pagination = req.pagination(page_keys=("page",), page_size_keys=("pageSize",), default_page=1, default_page_size=20, maximum_page_size=100)

    assert req.query_bool("include_disabled") is True
    assert req.query_text("thumbnail", default="") == "small"
    assert req.query_int("page", default=1, minimum=1) == 1
    assert req.query_int("pageSize", default=20, minimum=1, maximum=100) == 100
    assert req.preferred_language(supported=("zh-hans", "zh-hant", "en", "ja")) == "zh-hant"
    assert pagination == PaginationSpec(page=1, page_size=100)
    assert pagination.offset == 0
    assert pagination.max_page(0) == 1
    assert pagination.max_page(101) == 2
    assert parse_positive_int("250", 20, maximum=100) == 100
    assert normalize_language("en-US", supported=("zh-hans", "en")) == "en"


def test_load_request_supports_query_and_body_lists_and_choices():
    request = SimpleNamespace(
        method="POST",
        GET=QueryDict("tags=alpha&tags=beta&names=a%2Cb%2Cc&mode=send"),
        body=b'{"allowed_tools":["list_nodes",7],"mode":"DEBUG"}',
        jwt_payload=_jwt_payload(user_id=1, username="tester"),
        headers={},
        META={"REMOTE_ADDR": "127.0.0.1"},
    )

    req = load_request(request)

    assert req.query_list("tags") == ["alpha", "beta"]
    assert req.query_list("names") == ["a", "b", "c"]
    assert req.body_list("allowed_tools") == ["list_nodes", 7]
    assert req.value_list("allowed_tools") == ["list_nodes", 7]
    assert req.query_choice("mode", choices={"describe", "send"}) == "send"
    assert req.body_choice("mode", choices={"debug", "release"}) == "debug"
    assert parse_list(["a", "b", "c"], unique=True) == ["a", "b", "c"]
    assert parse_csv("x, y, ,z") == ["x", "y", "z"]
    assert parse_choice("SEND", {"describe", "send"}) == "send"


def test_parse_json_helpers_cover_common_plugin_settings_shapes():
    assert parse_json('{"enabled": true}') == {"enabled": True}
    assert parse_json(b'["a", "b"]') == ["a", "b"]
    assert parse_json("not-json", default={"fallback": True}) == {"fallback": True}
    assert parse_json_object('{"name": "hello"}', {}) == {"name": "hello"}
    assert parse_json_object('[]', {"fallback": True}) == {"fallback": True}
    assert parse_json_list('["alpha", 2]', []) == ["alpha", 2]
    assert parse_json_list('{"not": "a list"}', ["fallback"]) == ["fallback"]
    assert parse_text(False, default="fallback") == "fallback"
    assert parse_text({"unexpected": True}, default="fallback") == "fallback"
