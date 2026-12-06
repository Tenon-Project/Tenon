"""系统文档中心 URL 声明。"""

from django.urls import path

from . import api


urlpatterns = [
    path("groups", api.help_groups, name="help-groups"),
    path("documents", api.help_group_documents, name="help-group-documents"),
    path("documents/<str:owner_kind>/<str:owner_id>/<str:document_id>", api.help_document, name="help-document"),
    path("search", api.help_search, name="help-search"),
    path("assets/<str:owner_kind>/<str:owner_id>/<path:asset_path>", api.help_asset, name="help-asset"),
]
