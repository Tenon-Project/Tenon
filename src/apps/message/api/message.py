from smtplib import SMTPAuthenticationError, SMTPDataError, SMTPException, SMTPResponseException, SMTPServerDisconnected

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.message.models import MessageBody
from src.apps.message.services.notification_service import NotificationService
from src.apps.message.tasks import MessageDeliveryEnqueueError
from src.apps.message.utils.message_util import send, send_err_handle
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.messages import (
    MSG_MESSAGE_DELETED,
    MSG_MESSAGE_DELETED_READ,
    MSG_MESSAGE_NOT_FOUND,
    MSG_MESSAGE_NO_READ_MESSAGES,
    MSG_MESSAGE_NO_UNREAD_MESSAGES,
    MSG_MESSAGE_READ_ALL,
    MSG_OPERATION_FAILED,
    MSG_SUCCESS,
)
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, parse_positive_int
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success, i18n_text


def send_email(message: MessageBody):
    """发送邮件接口（保留向后兼容）。

    Args:
        message: 包含正文和收件人范围的消息封装对象。

    Returns:
        发送成功返回 ``True``，失败返回 ``False``。
    """
    try:
        send(message)
        return True
    except SMTPDataError as e:
        send_err_handle(f"邮件数据错误，发件人请使用合法的ASCII编码的文字: {e}")
    except SMTPServerDisconnected as e:
        send_err_handle(f"连接错误，请尝试使用SSL连接: {e}")
    except SMTPAuthenticationError:
        send_err_handle("邮件服务用户名或密码错误,认证失败,请检查配置")
    except SMTPResponseException as e:
        send_err_handle(f"邮件服务返回错误码{e.smtp_code},错误信息{e.smtp_error}")
    except SMTPException as e:
        send_err_handle(f"邮件发件地址错误,认证失败,请检查配置: {e}")
    except TimeoutError as e:
        send_err_handle(f"邮件服务端口错误,请检查配置: {e}")
    except Exception as e:
        send_err_handle(f"未知错误,请检查配置: {e}")
    return False


def get_meta(request):
    """返回消息模块元数据及当前用户的消息权限。

    Args:
        request: DRF HTTP 请求对象。

    Returns:
        包含分类、级别、渠道及权限标志的 API 响应。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    can_send = bool(user and authz.check_user_permission(user, "message.send"))
    can_manage_templates = bool(user and authz.check_user_permission(user, "message.template.manage"))
    return api_success(
        data=NotificationService.get_meta(
            can_send=can_send,
            can_manage_templates=can_manage_templates,
        ),
        message=i18n_text(MSG_SUCCESS, fallback="获取成功"),
    )


def get_message_list(request):
    """获取当前用户消息列表（统一委托 ``NotificationService``，支持 keyword/category/level/starred 筛选）。

    Args:
        request: 包含查询参数的 DRF HTTP 请求对象。

    Returns:
        包含分页消息列表及统计数据的 API 响应。
    """
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id)
    params = getattr(request, "validated_query_params", None) or request.query_params
    method = str(params.get("method") or "all")
    curr = params.get("currentPage") or params.get("page")
    page = parse_positive_int(curr, 1)
    page_size = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    keyword = str(params.get("keyword") or "")
    category = str(params.get("category") or "")
    level = str(params.get("level") or "")

    default_audit_publisher.write_access_log(user, request, "站内信", "获取消息列表")
    data = NotificationService.get_message_list(
        user_id=user.id,
        method=method,
        page=page,
        page_size=page_size,
        keyword=keyword,
        category=category,
        level=level,
    )
    return api_success(data=data, message=i18n_text(MSG_SUCCESS, fallback="获取成功"))


def get_by_id(request, message_id=None):
    """获取当前用户的单条消息详情并自动标记为已读。

    Args:
        request: DRF HTTP 请求对象。
        message_id: 路径参数中的消息 ID；为空时回退读取查询参数 ``id``。

    Returns:
        包含消息详情的 API 响应，消息不存在时返回失败响应。
    """
    msg_id = message_id or request.query_params.get('id')
    user = get_user_by_id(get_user_id_from_request(request))
    default_audit_publisher.write_access_log(user, request, "站内信", f"根据message_id获取消息：{msg_id}")
    detail = NotificationService.get_message_by_id(user_id=user.id, message_id=int(msg_id))
    if detail is None:
        return api_fail(message=i18n_text(MSG_MESSAGE_NOT_FOUND, fallback="消息不存在"))
    return api_success(data=detail, message=i18n_text(MSG_SUCCESS, fallback="获取成功"))


def update_state_by_id(request, message_id):
    """更新单条消息的已读或星标状态。

    Args:
        request: 包含已校验更新字段的 DRF HTTP 请求对象。
        message_id: 目标消息 ID。

    Returns:
        包含更新后消息详情的 API 响应，消息不存在时返回失败响应。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    data = request.validated_data
    detail = NotificationService.update_message_state(
        user_id=user.id,
        message_id=int(message_id),
        read=data.get("read"),
        starred=data.get("starred"),
    )
    if detail is None:
        return api_fail(message=i18n_text(MSG_MESSAGE_NOT_FOUND, fallback="消息不存在"))
    return api_success(data=detail, message=i18n_text(MSG_SUCCESS, fallback="更新成功"))


def batch_operate(request):
    """对当前用户的多条消息执行批量操作。

    Args:
        request: 包含已校验消息 ID 列表与操作类型的 DRF HTTP 请求对象。

    Returns:
        包含受影响条数的 API 响应，参数非法时返回 400 错误响应。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    data = request.validated_data
    try:
        affected = NotificationService.batch_operate(
            user_id=user.id,
            message_ids=data.get("messageIds") or [],
            action=data.get("action") or "",
        )
    except ValueError as exc:
        return api_fail(message=str(exc), http_status=400)
    return api_success(data={"affected": affected}, message=i18n_text(MSG_SUCCESS, fallback="操作成功"))


def get_unread(request):
    """获取当前用户的未读消息数量。

    Args:
        request: DRF HTTP 请求对象。

    Returns:
        包含未读消息数量的 API 响应。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    default_audit_publisher.write_access_log(user, request, "站内信", "获取未读消息数量")
    return api_success(
        data=NotificationService.get_unread_count(user_id=user.id),
        message=i18n_text(MSG_SUCCESS, fallback="获取成功"),
    )


def delete_all(request):
    """删除当前用户的全部已读消息。

    Args:
        request: DRF HTTP 请求对象。

    Returns:
        包含已删除数量的 API 响应。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    count = NotificationService.delete_all_read(user_id=user.id)
    if count > 0:
        return api_success(
            data={"deleted": count},
            message=i18n_text(MSG_MESSAGE_DELETED_READ, fallback=f"删除成功，删除了{count}条已读信息", count=count),
        )
    return api_success(data={"deleted": 0}, message=i18n_text(MSG_MESSAGE_NO_READ_MESSAGES, fallback="没有已读消息"))


def read_all(request):
    """将当前用户的全部未读消息标记为已读。

    Args:
        request: DRF HTTP 请求对象。

    Returns:
        包含已更新数量的 API 响应。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    count = NotificationService.read_all(user_id=user.id)
    if count > 0:
        return api_success(
            data={"updated": count},
            message=i18n_text(MSG_MESSAGE_READ_ALL, fallback=f"操作成功，已将{count}条信息标记为已读", count=count),
        )
    return api_success(data={"updated": 0}, message=i18n_text(MSG_MESSAGE_NO_UNREAD_MESSAGES, fallback="没有未读消息"))


def delete_by_id(request, message_id=None):
    """删除当前用户的单条消息。

    Args:
        request: DRF HTTP 请求对象。
        message_id: 路径参数中的消息 ID；为空时回退读取查询参数 ``id``。

    Returns:
        操作成功的 API 响应。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    msg_id = message_id or request.query_params.get('id')
    NotificationService.delete_by_id(user_id=user.id, message_id=int(msg_id))
    return api_success(message=i18n_text(MSG_MESSAGE_DELETED, fallback="删除成功"))


@api_permission("message.send")
def list_recipients(request):
    """列出管理员发信时可选的收件用户与权限组。

    Args:
        request: DRF HTTP 请求对象。

    Returns:
        包含用户与权限组选项的 API 响应。
    """
    return api_success(
        data=NotificationService.list_recipient_options(),
        message=i18n_text(MSG_SUCCESS, fallback="获取成功"),
    )


@api_permission("message.send")
def send_admin_message(request):
    """发送管理员编写的站内信或系统公告。

    Args:
        request: 包含已校验发信参数的 DRF HTTP 请求对象。

    Returns:
        包含投递数量的 API 响应，失败时返回对应错误响应。
    """
    user_id = get_user_id_from_request(request)
    data = request.validated_data
    try:
        result = NotificationService.send_admin_message(
            sender_id=user_id,
            target_type=data["targetType"],
            title=data.get("title", ""),
            content=data.get("content", ""),
            category=data.get("category", "announcement"),
            level=data.get("level", "info"),
            user_ids=data.get("userIds") or [],
            group_ids=data.get("groupIds") or [],
            link_url=data.get("linkUrl", ""),
            link_label=data.get("linkLabel", ""),
            template_key=data.get("templateKey", ""),
            variables=data.get("variables") or {},
            channels=data.get("channels") or None,
        )
    except MessageDeliveryEnqueueError as exc:
        return api_fail(
            message=i18n_text(MSG_OPERATION_FAILED, fallback="操作失败"),
            code="MESSAGE_DELIVERY_PARTIAL" if exc.submitted_channels else "MESSAGE_DELIVERY_UNAVAILABLE",
            data={"submittedChannels": list(exc.submitted_channels), "failedChannels": list(exc.failed_channels)},
            http_status=503,
        )
    except ValueError as exc:
        return api_fail(message=str(exc), http_status=400)
    return api_success(data=result, message=i18n_text(MSG_SUCCESS, fallback="发送成功"))


@api_permission("message.template.manage")
def list_templates(request):
    """列出所有已注册消息模板（含覆写与自定义模板）。

    Args:
        request: DRF HTTP 请求对象。

    Returns:
        包含模板列表的 API 响应。
    """
    return api_success(
        data={"list": NotificationService.list_templates()},
        message=i18n_text(MSG_SUCCESS, fallback="获取成功"),
    )


@api_permission("message.template.manage")
def create_template(request):
    """创建新的自定义消息模板。

    Args:
        request: 包含已校验模板参数的 DRF HTTP 请求对象。

    Returns:
        包含新建模板数据的 API 响应，参数非法时返回 400 错误响应。
    """
    user_id = get_user_id_from_request(request)
    data = request.validated_data
    key = str(data.get("key") or "").strip()
    try:
        result = NotificationService.upsert_template(
            actor_id=user_id,
            template_key=key,
            data=data,
            is_create=True,
        )
    except ValueError as exc:
        return api_fail(message=str(exc), http_status=400)
    return api_success(data=result, message=i18n_text(MSG_SUCCESS, fallback="创建成功"))


@api_permission("message.template.manage")
def get_template_detail(request, template_key):
    """获取指定消息模板的详情。

    Args:
        request: DRF HTTP 请求对象。
        template_key: 消息模板唯一标识。

    Returns:
        包含模板详情的 API 响应，不存在时返回 404 错误响应。
    """
    detail = NotificationService.get_template_detail(template_key)
    if detail is None:
        return api_fail(message="模板不存在", http_status=404)
    return api_success(data=detail, message=i18n_text(MSG_SUCCESS, fallback="获取成功"))


@api_permission("message.template.manage")
def update_template(request, template_key):
    """更新或覆写现有消息模板。

    Args:
        request: 包含已校验模板参数的 DRF HTTP 请求对象。
        template_key: 消息模板唯一标识。

    Returns:
        包含更新后模板数据的 API 响应，参数非法时返回 400 错误响应。
    """
    user_id = get_user_id_from_request(request)
    data = request.validated_data
    try:
        result = NotificationService.upsert_template(
            actor_id=user_id,
            template_key=template_key,
            data=data,
            is_create=False,
        )
    except ValueError as exc:
        return api_fail(message=str(exc), http_status=400)
    return api_success(data=result, message=i18n_text(MSG_SUCCESS, fallback="保存成功"))


@api_permission("message.template.manage")
def delete_or_reset_template(request, template_key):
    """删除自定义模板或清除覆写以恢复默认模板。

    Args:
        request: DRF HTTP 请求对象。
        template_key: 消息模板唯一标识。

    Returns:
        包含操作结果的 API 响应，模板不存在时返回 404 错误响应。
    """
    user_id = get_user_id_from_request(request)
    try:
        result = NotificationService.reset_or_delete_template(
            actor_id=user_id,
            template_key=template_key,
        )
    except ValueError as exc:
        return api_fail(message=str(exc), http_status=404)
    return api_success(data=result, message=i18n_text(MSG_SUCCESS, fallback="操作成功"))


@api_permission("message.template.manage")
def preview_template(request):
    """按指定渠道实时渲染消息模板预览。

    Args:
        request: 包含已校验预览参数的 DRF HTTP 请求对象。

    Returns:
        包含渲染后标题、正文、HTML 及映射参数的 API 响应。
    """
    data = request.validated_data
    result = NotificationService.preview_template(
        channel_id=data.get("channelId", "site"),
        title_template=data.get("titleTemplate", ""),
        content_template=data.get("contentTemplate", ""),
        format_type=data.get("format", "text"),
        design_schema=data.get("designSchema"),
        param_mapping=data.get("paramMapping"),
        level=data.get("level", "info"),
        variables=data.get("variables"),
    )
    return api_success(data=result, message=i18n_text(MSG_SUCCESS, fallback="预览成功"))


@api_permission("message.template.manage")
def send_test_email(request):
    """根据指定邮件模板配置将测试邮件投递任务入队。

    Args:
        request: 包含已校验测试邮件参数的 DRF HTTP 请求对象。

    Returns:
        包含入队任务信息的 API 响应，失败时返回 400 错误响应。
    """
    data = request.validated_data
    try:
        result = NotificationService.send_test_email(
            recipient_email=data["recipientEmail"],
            subject_template=data.get("subjectTemplate", ""),
            format_type=data.get("format", "visual"),
            content_template=data.get("contentTemplate", ""),
            design_schema=data.get("designSchema"),
            level=data.get("level", "info"),
            variables=data.get("variables"),
        )
    except (ValueError, RuntimeError) as exc:
        return api_fail(message=str(exc), http_status=400)
    except Exception as exc:
        return api_fail(message=f"测试邮件发送失败: {exc}", http_status=400)
    return api_success(data=result, message=i18n_text(MSG_SUCCESS, fallback="测试邮件已发送"))
