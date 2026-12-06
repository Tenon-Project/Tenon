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
    query_serializer_classes = {"get": ContainerImageListQuerySerializer}
    request_serializer_classes = {"post": ContainerImageCreateSerializer}
    response_serializer_classes = {
        "get": ContainerImageListResponseSerializer,
        "post": ContainerImageResponseSerializer,
    }

    @extend_schema(parameters=[ContainerImageListQuerySerializer], responses=ContainerImageListResponseSerializer)
    def get(self, request):
        return image_manager.list_images(request)

    @extend_schema(request=ContainerImageCreateSerializer, responses=ContainerImageResponseSerializer)
    def post(self, request):
        return image_manager.create_image(request)


class ContainerImageRegistryInfoAPIView(SerializerAPIView):
    query_serializer_classes = {"get": RegistryInfoQuerySerializer}
    response_serializer_class = RegistryInfoResponseSerializer

    @extend_schema(parameters=[RegistryInfoQuerySerializer], responses=RegistryInfoResponseSerializer)
    def get(self, request):
        return image_manager.get_registry_info(request)


class ContainerImageRegistryAuthAPIView(SerializerAPIView):
    authentication_classes = [ContainerRegistryBasicAuthentication]
    permission_classes = [AllowAny]

    @extend_schema(responses=None)
    def get(self, request):
        return image_manager.registry_auth_request(request)

    @extend_schema(request=None, responses=None)
    def post(self, request):
        return image_manager.registry_auth_request(request)


class ContainerImageStsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": ContainerImageStsSerializer}
    response_serializer_classes = {"post": S3CredentialsResponseSerializer}

    @extend_schema(request=ContainerImageStsSerializer, responses=S3CredentialsResponseSerializer)
    def post(self, request):
        return image_manager.issue_s3_credentials(request)


class ContainerImagePushSessionsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PushSessionListQuerySerializer}
    request_serializer_classes = {"post": PushSessionCreateSerializer}
    response_serializer_classes = {
        "get": PushSessionListResponseSerializer,
        "post": PushSessionResponseSerializer,
    }

    @extend_schema(parameters=[PushSessionListQuerySerializer], responses=PushSessionListResponseSerializer)
    def get(self, request):
        return image_manager.list_push_sessions(request)

    @extend_schema(request=PushSessionCreateSerializer, responses=PushSessionResponseSerializer)
    def post(self, request):
        return image_manager.create_push_session(request)


class ContainerImagePullSessionsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PullSessionCreateSerializer}
    response_serializer_classes = {"post": PullSessionResponseSerializer}

    @extend_schema(request=PullSessionCreateSerializer, responses=PullSessionResponseSerializer)
    def post(self, request):
        return image_manager.create_pull_session(request)


class ContainerImagePushSessionRevokeAPIView(SerializerAPIView):
    response_serializer_class = PushSessionResponseSerializer

    @extend_schema(request=None, responses=PushSessionResponseSerializer)
    def post(self, request, session_id):
        return image_manager.revoke_push_session(request, session_id=session_id)


class ContainerImageImportsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": ImportTaskListQuerySerializer}
    request_serializer_classes = {"post": ImportTaskCreateSerializer}
    response_serializer_classes = {
        "get": ImportTaskListResponseSerializer,
        "post": ImportTaskResponseSerializer,
    }

    @extend_schema(parameters=[ImportTaskListQuerySerializer], responses=ImportTaskListResponseSerializer)
    def get(self, request):
        return image_manager.list_import_tasks(request)

    @extend_schema(request=ImportTaskCreateSerializer, responses=ImportTaskResponseSerializer)
    def post(self, request):
        return image_manager.create_import_task(request)


class ContainerImageImportDetailAPIView(SerializerAPIView):
    response_serializer_class = ImportTaskResponseSerializer

    @extend_schema(responses=ImportTaskResponseSerializer)
    def get(self, request, task_id):
        return image_manager.get_import_task(request, task_id=task_id)


class ContainerImageImportRetryAPIView(SerializerAPIView):
    response_serializer_class = ImportTaskResponseSerializer

    @extend_schema(request=None, responses=ImportTaskResponseSerializer)
    def post(self, request, task_id):
        return image_manager.retry_import_task(request, task_id=task_id)


class ContainerImageSyncPushedAPIView(SerializerAPIView):
    request_serializer_classes = {"post": SyncPushedImageSerializer}
    response_serializer_classes = {"post": ContainerImageResponseSerializer}

    @extend_schema(request=SyncPushedImageSerializer, responses=ContainerImageResponseSerializer)
    def post(self, request):
        return image_manager.sync_pushed_image(request)


class ContainerImageDetailAPIView(SerializerAPIView):
    request_serializer_classes = {"put": ContainerImageUpdateSerializer}
    response_serializer_classes = {
        "get": ContainerImageResponseSerializer,
        "put": ContainerImageResponseSerializer,
        "delete": ContainerImageMessageResponseSerializer,
    }

    @extend_schema(responses=ContainerImageResponseSerializer)
    def get(self, request, image_id):
        return image_manager.get_image_detail(request, image_id=image_id)

    @extend_schema(request=ContainerImageUpdateSerializer, responses=ContainerImageResponseSerializer)
    def put(self, request, image_id):
        return image_manager.update_image(request, image_id=image_id)

    @extend_schema(responses=ContainerImageMessageResponseSerializer)
    def delete(self, request, image_id):
        return image_manager.delete_image(request, image_id=image_id)


class ContainerImageArtifactsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": ArtifactCreateSerializer}
    response_serializer_classes = {
        "get": ArtifactListResponseSerializer,
        "post": ArtifactResponseSerializer,
    }

    @extend_schema(responses=ArtifactListResponseSerializer)
    def get(self, request, image_id):
        return image_manager.list_artifacts(request, image_id=image_id)

    @extend_schema(request=ArtifactCreateSerializer, responses=ArtifactResponseSerializer)
    def post(self, request, image_id):
        return image_manager.create_artifact(request, image_id=image_id)


class ContainerImageArtifactCompleteAPIView(SerializerAPIView):
    response_serializer_class = ArtifactResponseSerializer

    @extend_schema(request=None, responses=ArtifactResponseSerializer)
    def post(self, request, image_id, artifact_id):
        return image_manager.complete_artifact_upload(request, image_id=image_id, artifact_id=artifact_id)


class ContainerImagePublishAPIView(SerializerAPIView):
    response_serializer_class = ContainerImageResponseSerializer

    @extend_schema(request=None, responses=ContainerImageResponseSerializer)
    def post(self, request, image_id):
        return image_manager.publish_image(request, image_id=image_id)


class ContainerImageDisableAPIView(SerializerAPIView):
    response_serializer_class = ContainerImageResponseSerializer

    @extend_schema(request=None, responses=ContainerImageResponseSerializer)
    def post(self, request, image_id):
        return image_manager.disable_image(request, image_id=image_id)


class ContainerImageImmutableAPIView(SerializerAPIView):
    response_serializer_class = ContainerImageResponseSerializer

    @extend_schema(request=None, responses=ContainerImageResponseSerializer)
    def patch(self, request, image_id):
        return image_manager.toggle_image_immutable(request, image_id=image_id)


class ContainerImageBuildsAPIView(SerializerAPIView):
    @extend_schema(responses=None)
    def get(self, request):
        return image_manager.list_build_tasks(request)

    @extend_schema(request=None, responses=None)
    def post(self, request):
        return image_manager.create_build_task(request)


class ContainerImageBuildDetailAPIView(SerializerAPIView):
    @extend_schema(responses=None)
    def get(self, request, task_id):
        return image_manager.get_build_task(request, task_id=task_id)


class ContainerImageBuildRetryAPIView(SerializerAPIView):
    @extend_schema(request=None, responses=None)
    def post(self, request, task_id):
        return image_manager.retry_build_task(request, task_id=task_id)


class ContainerImageBuildCancelAPIView(SerializerAPIView):
    @extend_schema(request=None, responses=None)
    def post(self, request, task_id):
        return image_manager.cancel_build_task(request, task_id=task_id)


class ContainerImageBuildTargetNodesAPIView(SerializerAPIView):
    @extend_schema(responses=None)
    def get(self, request):
        return image_manager.list_build_target_nodes(request)


class ContainerImageBuildTargetGroupsAPIView(SerializerAPIView):
    @extend_schema(responses=None)
    def get(self, request):
        return image_manager.list_build_target_groups(request)


class ContainerImageContextsAPIView(SerializerAPIView):
    @extend_schema(responses=None)
    def get(self, request):
        return image_manager.list_build_contexts(request)

    @extend_schema(request=None, responses=None)
    def post(self, request):
        return image_manager.create_build_context(request)


class ContainerImageContextDetailAPIView(SerializerAPIView):
    @extend_schema(request=None, responses=None)
    def get(self, request, context_id):
        return image_manager.get_build_context(request, context_id=context_id)

    @extend_schema(request=None, responses=None)
    def put(self, request, context_id):
        return image_manager.update_build_context(request, context_id=context_id)

    @extend_schema(responses=None)
    def delete(self, request, context_id):
        return image_manager.delete_build_context(request, context_id=context_id)


class ContainerImageContextVersionsAPIView(SerializerAPIView):
    @extend_schema(responses=None)
    def get(self, request, context_id):
        return image_manager.list_build_context_versions(request, context_id=context_id)


class ContainerImageContextVersionDetailAPIView(SerializerAPIView):
    @extend_schema(responses=None)
    def get(self, request, context_id, version_id):
        return image_manager.get_build_context_version(request, context_id=context_id, version_id=version_id)


class ContainerImageContextPrepareUploadAPIView(SerializerAPIView):
    @extend_schema(request=None, responses=None)
    def post(self, request, context_id):
        return image_manager.prepare_build_context_directory_upload(request, context_id=context_id)


class ContainerImageContextCommitUploadAPIView(SerializerAPIView):
    @extend_schema(request=None, responses=None)
    def post(self, request, context_id):
        return image_manager.commit_build_context_directory_upload(request, context_id=context_id)


class ContainerImageContextEditorAPIView(SerializerAPIView):
    @extend_schema(request=None, responses=None)
    def post(self, request, context_id):
        return image_manager.commit_build_context_editor(request, context_id=context_id)


class ContainerImageContextFilesAPIView(SerializerAPIView):
    @extend_schema(responses=None)
    def get(self, request, context_id):
        return image_manager.list_build_context_files(request, context_id=context_id)

    @extend_schema(request=None, responses=None)
    def post(self, request, context_id):
        return image_manager.commit_build_context_files(request, context_id=context_id)


class ContainerImageContextFileAPIView(SerializerAPIView):
    @extend_schema(responses=None)
    def get(self, request, context_id):
        return image_manager.read_build_context_file(request, context_id=context_id)


class ContainerImageScanAPIView(SerializerAPIView):
    @extend_schema(request=None, responses=None)
    def post(self, request, image_id):
        return image_manager.trigger_scan(request, image_id=image_id)


class ContainerImageScanResultsAPIView(SerializerAPIView):
    @extend_schema(request=None, responses=None)
    def get(self, request, image_id):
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
        node_uuid = request.query_params.get("node_uuid", "").strip() or None
        return registry_account_manager.list_registry_accounts(request, node_uuid=node_uuid)

    @extend_schema(request=RegistryAccountCreateSerializer, responses=RegistryAccountResponseSerializer)
    def post(self, request):
        return registry_account_manager.create_registry_account(request)


class RegistryAccountDetailAPIView(SerializerAPIView):
    """仓库账户详情。"""
    response_serializer_class = RegistryAccountResponseSerializer

    @extend_schema(responses=RegistryAccountResponseSerializer)
    def get(self, request, account_id):
        return registry_account_manager.get_registry_account_detail(request, account_id=int(account_id))


class RegistryAccountUpdateAPIView(SerializerAPIView):
    """仓库账户更新。"""
    request_serializer_classes = {"post": RegistryAccountUpdateSerializer}
    response_serializer_classes = {"post": RegistryAccountResponseSerializer}

    @extend_schema(request=RegistryAccountUpdateSerializer, responses=RegistryAccountResponseSerializer)
    def post(self, request, account_id):
        return registry_account_manager.update_registry_account(request, account_id=int(account_id))


class RegistryAccountDeleteAPIView(SerializerAPIView):
    """仓库账户删除。"""
    response_serializer_class = ContainerImageMessageResponseSerializer

    @extend_schema(request=None, responses=ContainerImageMessageResponseSerializer)
    def post(self, request, account_id):
        return registry_account_manager.delete_registry_account(request, account_id=int(account_id))


class RegistryAccountVerifyAPIView(SerializerAPIView):
    """仓库账户连接验证。"""
    response_serializer_class = RegistryAccountVerifyResponseSerializer

    @extend_schema(request=None, responses=RegistryAccountVerifyResponseSerializer)
    def post(self, request, account_id):
        return registry_account_manager.verify_registry_account(request, account_id=int(account_id))
