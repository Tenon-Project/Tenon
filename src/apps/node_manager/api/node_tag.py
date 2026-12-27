"""节点标签的 HTTP API 视图：按可见节点范围搜索标签。"""
from src.apps.core.authz.resource import default_resource_authz_service
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.models import Node_Tag
from src.apps.node_manager.utils.tagUtil import get_tag_by_name
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.messages import MSG_PARAMS_INCOMPLETE
from src.util.permissions import PERM_NODE_VIEW_ALL
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_error, api_success, i18n_text


def search_tag(req):
    """搜索tag（非全节点只读用户仅返回其可见节点关联的标签）"""
    tag = req.query_params.get('tag') if req.method == 'GET' else None
    if not tag:
        req_json = req.validated_data or {}
        tag = req_json.get('tag')
    if not tag:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))

    user = get_user_by_id(get_user_id_from_request(req))
    if user:
        visible_nodes = default_resource_authz_service.filter_nodes(user, "node.view")
        tags = list(
            Node_Tag.objects.filter(tags__in=visible_nodes, tag_name__icontains=tag)
            .distinct()
            .values_list("tag_name", flat=True)[:50]
        )
    else:
        tags = []
    return api_success(data={"tags": tags})
