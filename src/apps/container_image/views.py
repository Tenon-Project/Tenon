from drf_spectacular.utils import extend_schema
from rest_framework.permissions import AllowAny
from src.util.drf_views import SerializerAPIView

from src.apps.container_image.api import image_manager, registry_account_manager
from src.apps.container_image.authentication import ContainerRegistryBasicAuthentication
from src.apps.container_image.serializers import (
    ArtifactCreateSerializer,
    ArtifactListResponseSerializer,
    ArtifactResponseSerializer,
    ContainerImageCreateSerializer,
    ContainerImageListQuerySerializer,
    ContainerImageListResponseSerializer,
    ContainerImageMessageResponseSerializer,
    ContainerImageResponseSerializer,
    ContainerImageStsSerializer,
    ContainerImageUpdateSerializer,
    ImportTaskCreateSerializer,
    ImportTaskListQuerySerializer,
    ImportTaskListResponseSerializer,
    ImportTaskResponseSerializer,
    S3CredentialsResponseSerializer,
    PullSessionResponseSerializer,
    PullSessionCreateSerializer,
    PushSessionCreateSerializer,
    PushSessionListQuerySerializer,
    PushSessionListResponseSerializer,
    PushSessionResponseSerializer,
    RegistryAccountCreateSerializer,
    RegistryAccountDataSerializer,
    RegistryAccountListQuerySerializer,
    RegistryAccountListResponseSerializer,
    RegistryAccountResponseSerializer,
    RegistryAccountUpdateSerializer,
    RegistryAccountVerifyResponseSerializer,
    RegistryInfoResponseSerializer,
    RegistryInfoQuerySerializer,
    SyncPushedImageSerializer,
)


class ContainerImageListCreateAPIView(SerializerAPIView):
    """容器镜像列表查询与创建接口视图。"""
    query_serializer_classes = {"get": ContainerImageListQuerySerializer}
    request_serializer_classes = {"post": ContainerImageCreateSerializer}
    response_serializer_classes = {
        "get": ContainerImageListResponseSerializer,
        "post": ContainerImageResponseSerializer,
    }

    @extend_schema(parameters=[ContainerImageListQuerySerializer], responses=ContainerImageListResponseSerializer)
    def get(self, request):
        """查询容器镜像分页列表。

        Args:
            request: HTTP GET 请求对象。

        Returns:
            容器镜像分页列表响应。
        """
        return image_manager.list_images(request)

    @extend_schema(request=ContainerImageCreateSerializer, responses=ContainerImageResponseSerializer)
    def post(self, request):
        """创建新的容器镜像记录。

        Args:
            request: HTTP POST 请求对象。

        Returns:
            新创建容器镜像的响应。
        """
        return image_manager.create_image(request)


class ContainerImageRegistryInfoAPIView(SerializerAPIView):
    """镜像仓库连接信息查询接口视图。"""
    query_serializer_classes = {"get": RegistryInfoQuerySerializer}
    response_serializer_class = RegistryInfoResponseSerializer

    @extend_schema(parameters=[RegistryInfoQuerySerializer], responses=RegistryInfoResponseSerializer)
    def get(self, request):
        """获取镜像仓库配置与推送示例信息。

        Args:
            request: HTTP GET 请求对象。

        Returns:
            仓库连接信息响应。
        """
        return image_manager.get_registry_info(request)


class ContainerImageRegistryAuthAPIView(SerializerAPIView):
    """Docker Registry 反向代理认证子请求接口视图。"""
    authentication_classes = [ContainerRegistryBasicAuthentication]
    permission_classes = [AllowAny]

    @extend_schema(responses=None)
    def get(self, request):
        """校验 Registry GET 认证子请求。

        Args:
            request: HTTP GET 请求对象。

        Returns:
            认证结果 HTTP 响应。
        """
        return image_manager.registry_auth_request(request)

    @extend_schema(request=None, responses=None)
    def post(self, request):
        """校验 Registry POST 认证子请求。

        Args:
            request: HTTP POST 请求对象。

        Returns:
            认证结果 HTTP 响应。
        """
        return image_manager.registry_auth_request(request)


class ContainerImageStsAPIView(SerializerAPIView):
    """容器镜像 S3 临时凭证签发接口视图。"""
    request_serializer_classes = {"post": ContainerImageStsSerializer}
    response_serializer_classes = {"post": S3CredentialsResponseSerializer}

    @extend_schema(request=ContainerImageStsSerializer, responses=S3CredentialsResponseSerializer)
    def post(self, request):
        """签发限定在镜像前缀内的 S3 临时凭证。

        Args:
            request: HTTP POST 请求对象。

        Returns:
            S3 临时凭证响应。
        """
        return image_manager.issue_s3_credentials(request)


class ContainerImagePushSessionsAPIView(SerializerAPIView):
    """Docker Push 临时会话列表与签发接口视图。"""
    query_serializer_classes = {"get": PushSessionListQuerySerializer}
    request_serializer_classes = {"post": PushSessionCreateSerializer}
    response_serializer_classes = {
        "get": PushSessionListResponseSerializer,
        "post": PushSessionResponseSerializer,
    }

    @extend_schema(parameters=[PushSessionListQuerySerializer], responses=PushSessionListResponseSerializer)
    def get(self, request):
        """查询 Push 临时会话分页列表。

        Args:
            request: HTTP GET 请求对象。

        Returns:
            Push 临时会话分页列表响应。
        """
        return image_manager.list_push_sessions(request)

    @extend_schema(request=PushSessionCreateSerializer, responses=PushSessionResponseSerializer)
    def post(self, request):
        """签发新的 Push 临时会话。

        Args:
            request: HTTP POST 请求对象。

        Returns:
            新签发会话详情响应。
        """
        return image_manager.create_push_session(request)


class ContainerImagePullSessionsAPIView(SerializerAPIView):
    """Docker Pull 临时会话签发接口视图。"""
    request_serializer_classes = {"post": PullSessionCreateSerializer}
    response_serializer_classes = {"post": PullSessionResponseSerializer}

    @extend_schema(request=PullSessionCreateSerializer, responses=PullSessionResponseSerializer)
    def post(self, request):
        """签发用于拉取已发布镜像的 Pull 临时会话。

        Args:
            request: HTTP POST 请求对象。

        Returns:
            新签发 Pull 会话详情响应。
        """
        return image_manager.create_pull_session(request)


class ContainerImagePushSessionRevokeAPIView(SerializerAPIView):
    """撤销 Docker Push 临时会话接口视图。"""
    response_serializer_class = PushSessionResponseSerializer

    @extend_schema(request=None, responses=PushSessionResponseSerializer)
    def post(self, request, session_id):
        """撤销指定的 Push 临时会话。

        Args:
            request: HTTP POST 请求对象。
            session_id: 目标会话 ID。

        Returns:
            已撤销会话响应。
        """
        return image_manager.revoke_push_session(request, session_id=session_id)


class ContainerImagePushSessionDetailAPIView(SerializerAPIView):
    response_serializer_classes = {"get": PushSessionResponseSerializer}

    @extend_schema(responses=PushSessionResponseSerializer)
    def get(self, request, session_id):
        return image_manager.get_push_session(request, session_id=session_id)


class ContainerImageImportsAPIView(SerializerAPIView):
    """公网镜像导入任务列表与创建接口视图。"""
    query_serializer_classes = {"get": ImportTaskListQuerySerializer}
    request_serializer_classes = {"post": ImportTaskCreateSerializer}
    response_serializer_classes = {
        "get": ImportTaskListResponseSerializer,
        "post": ImportTaskResponseSerializer,
    }

    @extend_schema(parameters=[ImportTaskListQuerySerializer], responses=ImportTaskListResponseSerializer)
    def get(self, request):
        """查询公网镜像导入任务分页列表。

        Args:
            request: HTTP GET 请求对象。

        Returns:
            导入任务分页列表响应。
        """
        return image_manager.list_import_tasks(request)

    @extend_schema(request=ImportTaskCreateSerializer, responses=ImportTaskResponseSerializer)
    def post(self, request):
        """创建并启动公网镜像导入任务。

        Args:
            request: HTTP POST 请求对象。

        Returns:
            新建导入任务响应。
        """
        return image_manager.create_import_task(request)


class ContainerImageImportDetailAPIView(SerializerAPIView):
    """公网镜像导入任务详情接口视图。"""
    response_serializer_class = ImportTaskResponseSerializer

    @extend_schema(responses=ImportTaskResponseSerializer)
    def get(self, request, task_id):
        """获取指定公网镜像导入任务详情。

        Args:
            request: HTTP GET 请求对象。
            task_id: 导入任务 ID。

        Returns:
            导入任务详情响应。
        """
        return image_manager.get_import_task(request, task_id=task_id)


class ContainerImageImportRetryAPIView(SerializerAPIView):
    """重试公网镜像导入任务接口视图。"""
    response_serializer_class = ImportTaskResponseSerializer

    @extend_schema(request=None, responses=ImportTaskResponseSerializer)
    def post(self, request, task_id):
        """重置失败的公网镜像导入任务并重新执行。

        Args:
            request: HTTP POST 请求对象。
            task_id: 导入任务 ID。

        Returns:
            重置后的导入任务响应。
        """
        return image_manager.retry_import_task(request, task_id=task_id)


class ContainerImageSyncPushedAPIView(SerializerAPIView):
    """同步已推送镜像元数据接口视图。"""
    request_serializer_classes = {"post": SyncPushedImageSerializer}
    response_serializer_classes = {"post": ContainerImageResponseSerializer}

    @extend_schema(request=SyncPushedImageSerializer, responses=ContainerImageResponseSerializer)
    def post(self, request):
        """根据 Registry 存储内容同步镜像元数据。

        Args:
            request: HTTP POST 请求对象。

        Returns:
            同步后的容器镜像详情响应。
        """
        return image_manager.sync_pushed_image(request)


class ContainerImageDetailAPIView(SerializerAPIView):
    """容器镜像详情、更新与删除接口视图。"""
    request_serializer_classes = {"put": ContainerImageUpdateSerializer}
    response_serializer_classes = {
        "get": ContainerImageResponseSerializer,
        "put": ContainerImageResponseSerializer,
        "delete": ContainerImageMessageResponseSerializer,
    }

    @extend_schema(responses=ContainerImageResponseSerializer)
    def get(self, request, image_id):
        """获取容器镜像详情及关联制品列表。

        Args:
            request: HTTP GET 请求对象。
            image_id: 目标镜像 ID。

        Returns:
            镜像详情响应。
        """
        return image_manager.get_image_detail(request, image_id=image_id)

    @extend_schema(request=ContainerImageUpdateSerializer, responses=ContainerImageResponseSerializer)
    def put(self, request, image_id):
        """更新容器镜像元数据。

        Args:
            request: HTTP PUT 请求对象。
            image_id: 目标镜像 ID。

        Returns:
            更新后的镜像响应。
        """
        return image_manager.update_image(request, image_id=image_id)

    @extend_schema(responses=ContainerImageMessageResponseSerializer)
    def delete(self, request, image_id):
        """删除容器镜像及其关联构建任务和对象存储数据。

        Args:
            request: HTTP DELETE 请求对象。
            image_id: 目标镜像 ID。

        Returns:
            删除结果响应。
        """
        return image_manager.delete_image(request, image_id=image_id)


class ContainerImageArtifactsAPIView(SerializerAPIView):
    """容器镜像制品列表与创建接口视图。"""
    request_serializer_classes = {"post": ArtifactCreateSerializer}
    response_serializer_classes = {
        "get": ArtifactListResponseSerializer,
        "post": ArtifactResponseSerializer,
    }

    @extend_schema(responses=ArtifactListResponseSerializer)
    def get(self, request, image_id):
        """列出指定镜像的全部制品记录。

        Args:
            request: HTTP GET 请求对象。
            image_id: 目标镜像 ID。

        Returns:
            制品列表响应。
        """
        return image_manager.list_artifacts(request, image_id=image_id)

    @extend_schema(request=ArtifactCreateSerializer, responses=ArtifactResponseSerializer)
    def post(self, request, image_id):
        """登记镜像制品并签发预签名上传地址。

        Args:
            request: HTTP POST 请求对象。
            image_id: 目标镜像 ID。

        Returns:
            制品详情及上传地址响应。
        """
        return image_manager.create_artifact(request, image_id=image_id)


class ContainerImageArtifactCompleteAPIView(SerializerAPIView):
    """确认容器镜像制品上传完成接口视图。"""
    response_serializer_class = ArtifactResponseSerializer

    @extend_schema(request=None, responses=ArtifactResponseSerializer)
    def post(self, request, image_id, artifact_id):
        """校验对象存储中的制品并更新镜像汇总信息。

        Args:
            request: HTTP POST 请求对象。
            image_id: 目标镜像 ID。
            artifact_id: 目标制品 ID。

        Returns:
            确认后的制品详情响应。
        """
        return image_manager.complete_artifact_upload(request, image_id=image_id, artifact_id=artifact_id)


class ContainerImagePublishAPIView(SerializerAPIView):
    """发布容器镜像接口视图。"""
    response_serializer_class = ContainerImageResponseSerializer

    @extend_schema(request=None, responses=ContainerImageResponseSerializer)
    def post(self, request, image_id):
        """将已上传制品的镜像状态切换为可分发。

        Args:
            request: HTTP POST 请求对象。
            image_id: 目标镜像 ID。

        Returns:
            发布后的镜像详情响应。
        """
        return image_manager.publish_image(request, image_id=image_id)


class ContainerImageDisableAPIView(SerializerAPIView):
    """禁用容器镜像接口视图。"""
    response_serializer_class = ContainerImageResponseSerializer

    @extend_schema(request=None, responses=ContainerImageResponseSerializer)
    def post(self, request, image_id):
        """将指定容器镜像状态置为已禁用。

        Args:
            request: HTTP POST 请求对象。
            image_id: 目标镜像 ID。

        Returns:
            禁用后的镜像详情响应。
        """
        return image_manager.disable_image(request, image_id=image_id)


class ContainerImageImmutableAPIView(SerializerAPIView):
    """切换容器镜像不可变标签接口视图。"""
    response_serializer_class = ContainerImageResponseSerializer

    @extend_schema(request=None, responses=ContainerImageResponseSerializer)
    def patch(self, request, image_id):
        """设置或切换镜像标签的不可变属性。

        Args:
            request: HTTP PATCH 请求对象。
            image_id: 目标镜像 ID。

        Returns:
            更新后的镜像详情响应。
        """
        return image_manager.toggle_image_immutable(request, image_id=image_id)


class ContainerImageBuildsAPIView(SerializerAPIView):
    """容器镜像构建任务列表与创建接口视图。"""

    @extend_schema(responses=None)
    def get(self, request):
        """查询 Docker Build 任务分页列表。

        Args:
            request: HTTP GET 请求对象。

        Returns:
            构建任务分页列表响应。
        """
        return image_manager.list_build_tasks(request)

    @extend_schema(request=None, responses=None)
    def post(self, request):
        """创建并异步投递 Docker Build 任务。

        Args:
            request: HTTP POST 请求对象。

        Returns:
            新建构建任务响应。
        """
        return image_manager.create_build_task(request)


class ContainerImageBuildDetailAPIView(SerializerAPIView):
    """容器镜像构建任务详情接口视图。"""

    @extend_schema(responses=None)
    def get(self, request, task_id):
        """获取指定构建任务详情。

        Args:
            request: HTTP GET 请求对象。
            task_id: 构建任务 ID。

        Returns:
            构建任务详情响应。
        """
        return image_manager.get_build_task(request, task_id=task_id)


class ContainerImageBuildRetryAPIView(SerializerAPIView):
    """重试容器镜像构建任务接口视图。"""

    @extend_schema(request=None, responses=None)
    def post(self, request, task_id):
        """重置并重新投递失败或已取消的构建任务。

        Args:
            request: HTTP POST 请求对象。
            task_id: 构建任务 ID。

        Returns:
            重置后的构建任务响应。
        """
        return image_manager.retry_build_task(request, task_id=task_id)


class ContainerImageBuildCancelAPIView(SerializerAPIView):
    """取消容器镜像构建任务接口视图。"""

    @extend_schema(request=None, responses=None)
    def post(self, request, task_id):
        """请求取消未完成的构建任务。

        Args:
            request: HTTP POST 请求对象。
            task_id: 构建任务 ID。

        Returns:
            更新后的构建任务响应。
        """
        return image_manager.cancel_build_task(request, task_id=task_id)


class ContainerImageBuildTargetNodesAPIView(SerializerAPIView):
    """构建任务可用在线节点列表接口视图。"""

    @extend_schema(responses=None)
    def get(self, request):
        """获取可执行 Docker Build 的在线节点列表。

        Args:
            request: HTTP GET 请求对象。

        Returns:
            在线节点列表响应。
        """
        return image_manager.list_build_target_nodes(request)


class ContainerImageBuildTargetGroupsAPIView(SerializerAPIView):
    """构建任务可用集群列表接口视图。"""

    @extend_schema(responses=None)
    def get(self, request):
        """获取可用于集群构建的节点组列表。

        Args:
            request: HTTP GET 请求对象。

        Returns:
            集群列表响应。
        """
        return image_manager.list_build_target_groups(request)


class ContainerImageContextsAPIView(SerializerAPIView):
    """Build Context 列表与创建接口视图。"""

    @extend_schema(responses=None)
    def get(self, request):
        """查询 Build Context 分页列表。

        Args:
            request: HTTP GET 请求对象。

        Returns:
            Build Context 分页列表响应。
        """
        return image_manager.list_build_contexts(request)

    @extend_schema(request=None, responses=None)
    def post(self, request):
        """创建新的 Build Context。

        Args:
            request: HTTP POST 请求对象。

        Returns:
            新建 Build Context 响应。
        """
        return image_manager.create_build_context(request)


class ContainerImageContextDetailAPIView(SerializerAPIView):
    """Build Context 详情、更新与删除接口视图。"""

    @extend_schema(request=None, responses=None)
    def get(self, request, context_id):
        """获取指定 Build Context 详情。

        Args:
            request: HTTP GET 请求对象。
            context_id: Build Context ID。

        Returns:
            Build Context 详情响应。
        """
        return image_manager.get_build_context(request, context_id=context_id)

    @extend_schema(request=None, responses=None)
    def put(self, request, context_id):
        """更新指定 Build Context 配置。

        Args:
            request: HTTP PUT 请求对象。
            context_id: Build Context ID。

        Returns:
            更新后的 Build Context 响应。
        """
        return image_manager.update_build_context(request, context_id=context_id)

    @extend_schema(responses=None)
    def delete(self, request, context_id):
        """删除指定 Build Context 及其本地仓库。

        Args:
            request: HTTP DELETE 请求对象。
            context_id: Build Context ID。

        Returns:
            删除结果响应。
        """
        return image_manager.delete_build_context(request, context_id=context_id)


class ContainerImageContextVersionsAPIView(SerializerAPIView):
    """Build Context 版本列表接口视图。"""

    @extend_schema(responses=None)
    def get(self, request, context_id):
        """查询指定 Build Context 的版本分页列表。

        Args:
            request: HTTP GET 请求对象。
            context_id: Build Context ID。

        Returns:
            版本分页列表响应。
        """
        return image_manager.list_build_context_versions(request, context_id=context_id)


class ContainerImageContextVersionDetailAPIView(SerializerAPIView):
    """Build Context 版本详情接口视图。"""

    @extend_schema(responses=None)
    def get(self, request, context_id, version_id):
        """获取指定 Build Context 版本详情。

        Args:
            request: HTTP GET 请求对象。
            context_id: Build Context ID。
            version_id: 版本 ID。

        Returns:
            版本详情响应。
        """
        return image_manager.get_build_context_version(request, context_id=context_id, version_id=version_id)


class ContainerImageContextPrepareUploadAPIView(SerializerAPIView):
    """Build Context 目录归档上传准备接口视图。"""

    @extend_schema(request=None, responses=None)
    def post(self, request, context_id):
        """创建待上传版本并签发预签名上传地址。

        Args:
            request: HTTP POST 请求对象。
            context_id: Build Context ID。

        Returns:
            上传地址与版本信息响应。
        """
        return image_manager.prepare_build_context_directory_upload(request, context_id=context_id)


class ContainerImageContextCommitUploadAPIView(SerializerAPIView):
    """Build Context 目录归档上传提交接口视图。"""

    @extend_schema(request=None, responses=None)
    def post(self, request, context_id):
        """确认目录归档已上传并投递物化任务。

        Args:
            request: HTTP POST 请求对象。
            context_id: Build Context ID。

        Returns:
            已提交版本信息响应。
        """
        return image_manager.commit_build_context_directory_upload(request, context_id=context_id)


class ContainerImageContextEditorAPIView(SerializerAPIView):
    """Build Context 在线 Dockerfile 编辑提交接口视图。"""

    @extend_schema(request=None, responses=None)
    def post(self, request, context_id):
        """提交在线编辑的 Dockerfile 生成新版本。

        Args:
            request: HTTP POST 请求对象。
            context_id: Build Context ID。

        Returns:
            新建版本信息响应。
        """
        return image_manager.commit_build_context_editor(request, context_id=context_id)


class ContainerImageContextFilesAPIView(SerializerAPIView):
    """Build Context 文件列表与多文件提交接口视图。"""

    @extend_schema(responses=None)
    def get(self, request, context_id):
        """列出指定引用下的 Build Context 文件。

        Args:
            request: HTTP GET 请求对象。
            context_id: Build Context ID。

        Returns:
            文件列表响应。
        """
        return image_manager.list_build_context_files(request, context_id=context_id)

    @extend_schema(request=None, responses=None)
    def post(self, request, context_id):
        """提交多文件增改删操作生成新版本。

        Args:
            request: HTTP POST 请求对象。
            context_id: Build Context ID。

        Returns:
            新建版本信息响应。
        """
        return image_manager.commit_build_context_files(request, context_id=context_id)


class ContainerImageContextFileAPIView(SerializerAPIView):
    """Build Context 单文件读取接口视图。"""

    @extend_schema(responses=None)
    def get(self, request, context_id):
        """读取指定引用下的文本文件内容。

        Args:
            request: HTTP GET 请求对象。
            context_id: Build Context ID。

        Returns:
            文件内容响应。
        """
        return image_manager.read_build_context_file(request, context_id=context_id)


class ContainerImageScanAPIView(SerializerAPIView):
    """触发容器镜像漏洞扫描接口视图。"""

    @extend_schema(request=None, responses=None)
    def post(self, request, image_id):
        """将指定镜像的漏洞扫描任务投递到队列。

        Args:
            request: HTTP POST 请求对象。
            image_id: 目标镜像 ID。

        Returns:
            扫描任务触发结果响应。
        """
        return image_manager.trigger_scan(request, image_id=image_id)


class ContainerImageScanResultsAPIView(SerializerAPIView):
    """查询容器镜像漏洞扫描结果接口视图。"""

    @extend_schema(request=None, responses=None)
    def get(self, request, image_id):
        """获取指定镜像的漏洞扫描汇总结果。

        Args:
            request: HTTP GET 请求对象。
            image_id: 目标镜像 ID。

        Returns:
            漏洞扫描结果响应。
        """
        return image_manager.get_scan_results(request, image_id=image_id)


class RegistryAccountListCreateAPIView(SerializerAPIView):
    """仓库账户列表与创建。"""
    query_serializer_classes = {"get": RegistryAccountListQuerySerializer}
    request_serializer_classes = {"post": RegistryAccountCreateSerializer}
    response_serializer_classes = {
        "get": RegistryAccountListResponseSerializer,
        "post": RegistryAccountResponseSerializer,
    }

    @extend_schema(parameters=[RegistryAccountListQuerySerializer], responses=RegistryAccountListResponseSerializer)
    def get(self, request):
        """列出仓库账户，可按节点 UUID 筛选。

        Args:
            request: HTTP GET 请求对象。

        Returns:
            仓库账户列表响应。
        """
        node_uuid = request.query_params.get("node_uuid", "").strip() or None
        return registry_account_manager.list_registry_accounts(request, node_uuid=node_uuid)

    @extend_schema(request=RegistryAccountCreateSerializer, responses=RegistryAccountResponseSerializer)
    def post(self, request):
        """创建新的仓库账户。

        Args:
            request: HTTP POST 请求对象。

        Returns:
            新建仓库账户响应。
        """
        return registry_account_manager.create_registry_account(request)


class RegistryAccountDetailAPIView(SerializerAPIView):
    """仓库账户详情。"""
    response_serializer_class = RegistryAccountResponseSerializer

    @extend_schema(responses=RegistryAccountResponseSerializer)
    def get(self, request, account_id):
        """获取指定仓库账户详情。

        Args:
            request: HTTP GET 请求对象。
            account_id: 仓库账户 ID。

        Returns:
            仓库账户详情响应。
        """
        return registry_account_manager.get_registry_account_detail(request, account_id=int(account_id))


class RegistryAccountUpdateAPIView(SerializerAPIView):
    """仓库账户更新。"""
    request_serializer_classes = {"post": RegistryAccountUpdateSerializer}
    response_serializer_classes = {"post": RegistryAccountResponseSerializer}

    @extend_schema(request=RegistryAccountUpdateSerializer, responses=RegistryAccountResponseSerializer)
    def post(self, request, account_id):
        """更新指定仓库账户信息。

        Args:
            request: HTTP POST 请求对象。
            account_id: 仓库账户 ID。

        Returns:
            更新后的仓库账户响应。
        """
        return registry_account_manager.update_registry_account(request, account_id=int(account_id))


class RegistryAccountDeleteAPIView(SerializerAPIView):
    """仓库账户删除。"""
    response_serializer_class = ContainerImageMessageResponseSerializer

    @extend_schema(request=None, responses=ContainerImageMessageResponseSerializer)
    def post(self, request, account_id):
        """删除指定仓库账户。

        Args:
            request: HTTP POST 请求对象。
            account_id: 仓库账户 ID。

        Returns:
            删除结果响应。
        """
        return registry_account_manager.delete_registry_account(request, account_id=int(account_id))


class RegistryAccountVerifyAPIView(SerializerAPIView):
    """仓库账户连接验证。"""
    response_serializer_class = RegistryAccountVerifyResponseSerializer

    @extend_schema(request=None, responses=RegistryAccountVerifyResponseSerializer)
    def post(self, request, account_id):
        """验证指定仓库账户的连通性与认证信息。

        Args:
            request: HTTP POST 请求对象。
            account_id: 仓库账户 ID。

        Returns:
            验证结果响应。
        """
        return registry_account_manager.verify_registry_account(request, account_id=int(account_id))
