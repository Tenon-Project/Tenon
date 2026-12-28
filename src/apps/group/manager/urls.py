"""节点组管理模块的 URL 路由表：组管理与联邦入口。"""

from django.urls import path
from src.apps.group.manager import views
from src.apps.group.manager import views_federation

urlpatterns = [
    path('', views.GroupListCreateAPIView.as_view(), name='group-list-create'),
    path('overview', views.GroupWorkspaceOverviewAPIView.as_view(), name='group-workspace-overview'),
    path('<int:group_id>', views.GroupDetailAPIView.as_view(), name='group-detail'),
    path('<int:group_id>/tags', views.GroupTagAPIView.as_view(), name='group-tags'),
    path('<int:group_id>/rule', views.GroupRuleAPIView.as_view(), name='group-rule'),
    path('<int:group_id>/rule/preview', views.GroupRulePreviewAPIView.as_view(), name='group-rule-preview'),
    path('<int:group_id>/rule/resolve', views.GroupRuleResolveAPIView.as_view(), name='group-rule-resolve'),
    path('<int:group_id>/resolved-nodes', views.GroupResolvedNodesAPIView.as_view(), name='group-resolved-nodes'),
    # 联邦 API
    path('federations', views_federation.FederationListCreateAPIView.as_view(), name='federation-list-create'),
    path('federations/<str:federation_uuid>', views_federation.FederationDetailAPIView.as_view(), name='federation-detail'),
    path('federations/<str:federation_uuid>/execute', views_federation.FederationExecuteAPIView.as_view(), name='federation-execute'),
    path(
        'federations/<str:federation_uuid>/executions/<uuid:task_id>',
        views_federation.FederationExecutionStatusAPIView.as_view(),
        name='federation-execution-status',
    ),
]
