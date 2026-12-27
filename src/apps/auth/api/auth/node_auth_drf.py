from django.apps import apps
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny
from rest_framework.viewsets import GenericViewSet

from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.auth.api.auth.node_auth import verify_node_auth_payload
from src.apps.auth.api.auth.node_mtls import verify_node_mtls_identity
from src.apps.auth.serializers import NodeAuthSerializer
from src.util.Request import getClientIp
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_NODE_AUTH_FAILED, MSG_NODE_AUTH_SUCCESS, MSG_NODE_IPV6_UNSUPPORTED, MSG_NODE_NOT_FOUND, MSG_REQUEST_INVALID
from src.util.logger import Log
from src.util.jwtUtils import generate_access_token, generate_refresh_token, node_token_version

# 模块级获取 get_config 方法引用（非实际调用），config() 在函数内惰性调用。
config = apps.get_app_config('setting').get_config


class NodeAuthViewSet(GenericViewSet):
    """负责节点认证与 JWT 签发的 ViewSet。"""

    permission_classes = [AllowAny]
    serializer_class = NodeAuthSerializer

    @action(detail=False, methods=['post'])
    def auth(self, request):
        """通过 mTLS 绑定、HMAC 签名与 IP 限制校验节点身份并签发令牌。

        Args:
            request: 携带已校验节点认证字段的 DRF 请求对象。

        Returns:
            成功时返回包含访问/刷新 JWT 与服务端名称的响应，失败时返回错误响应。
        """
        serializer = NodeAuthSerializer(data=request.validated_data)
        if not serializer.is_valid():
            errors = serializer.errors
            field = list(errors.keys())[0]
            msg = str(errors[field][0])
            return api_fail(
                message=i18n_text(MSG_REQUEST_INVALID, fallback=msg, detail=msg),
                http_status=400,
            )

        node_name = serializer.validated_data.get("node_name")
        timestamp = serializer.validated_data.get("timestamp")
        signature = serializer.validated_data.get("signature")
        nonce = serializer.validated_data.get("nonce")
        node_ip = getClientIp(request)

        if not Node.objects.filter(name=node_name).exists():
            return api_fail(
                message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"),
                http_status=404,
            )

        node = Node.objects.get(name=node_name)
        mtls_valid, mtls_error = verify_node_mtls_identity(request, node)
        if not mtls_valid:
            Log.warning(f"节点{node.name}({node.uuid})认证失败：mTLS校验失败({mtls_error})，IP: {node_ip}")
            return api_fail(
                message=i18n_text(MSG_NODE_AUTH_FAILED, fallback="节点认证失败"),
                http_status=401,
            )
        if not verify_node_auth_payload(node, node_name, timestamp, signature, nonce=nonce):
            Log.warning(f"节点{node.name}({node.uuid})认证失败：Token错误，IP: {node_ip}")
            return api_fail(
                message=i18n_text(MSG_NODE_AUTH_FAILED, fallback="节点认证失败"),
                http_status=401,
            )

        if node.auth_restrictions_enable:
            match node.auth_restrictions_method:
                case 1:
                    import ipaddress
                    if not node_ip:
                        return api_fail(
                            message=i18n_text(MSG_NODE_AUTH_FAILED, fallback="节点认证失败"),
                            http_status=401,
                        )
                    client_ip = ipaddress.ip_address(node_ip)
                    if client_ip.version == 6:
                        return api_fail(
                            message=i18n_text(MSG_NODE_IPV6_UNSUPPORTED, fallback="暂不支持验证IPV6网段"),
                            http_status=400,
                        )
                    network = ipaddress.ip_network(node.auth_restrictions_value, strict=False)
                    if client_ip not in network:
                        Log.warning(f"节点{node.name}({node.uuid})认证失败：网段错误")
                        return api_fail(
                            message=i18n_text(MSG_NODE_AUTH_FAILED, fallback="节点认证失败"),
                            http_status=401,
                        )
                case 2:
                    if not node_ip or node_ip != node.auth_restrictions_value:
                        Log.warning(f"节点{node.name}({node.uuid})认证失败：IP错误")
                        return api_fail(
                            message=i18n_text(MSG_NODE_AUTH_FAILED, fallback="节点认证失败"),
                            http_status=401,
                        )
                case 3:
                    pass

        credential_version = node_token_version(str(node.uuid), node.token_hash)
        access_token = generate_access_token(
            0,
            node.name,
            is_node=True,
            node_uuid=str(node.uuid),
            node_token_version=credential_version,
        )
        refresh_token = generate_refresh_token(
            0,
            node.name,
            is_node=True,
            node_uuid=str(node.uuid),
            node_token_version=credential_version,
        )

        Node_BaseInfo.objects.get_or_create(node=node, defaults={"node_version": ""})

        return api_success(
            data={
                "access": access_token,
                "refresh": refresh_token,
                "server_name": config().base.website_name,
            },
            message=i18n_text(MSG_NODE_AUTH_SUCCESS, fallback="节点认证成功"),
        )
