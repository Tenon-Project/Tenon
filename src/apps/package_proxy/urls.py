"""pip 中央代理路由表。

T02 阶段暂无公开端点（管理 API 属 T12）；注册空路由模块以保证
manifest 声明的 ``urls_module`` 可加载，后续任务在同一前缀下扩展。
"""

urlpatterns: list = []  # T12 管理 API 落地时在同一前缀下扩展
