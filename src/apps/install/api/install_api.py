import json
import ipaddress
import secrets
from urllib.parse import urlparse

from django.core.cache import cache
from django.http import HttpResponseNotAllowed
from rest_framework.authentication import BaseAuthentication

from src.apps.core.http.trusted_ingress import (
    TRUSTED_INGRESS_VERIFIED_META_KEY,
    TRUSTED_INGRESS_VERIFIED_VALUE,
)
from src.apps.core.validation.network_rules import (
    SSRFBlockedError,
    ResolvedOutboundHost,
    ResolvedOutboundUrl,
    resolve_outbound_host,
    resolve_outbound_url,
)
from src.apps.install.services.connection_tests import (
    test_database_connection,
    test_s3_connection,
    test_redis_connection,
    check_tdengine_connection,
)
from src.apps.install.api.validators import (
    validate_admin_data as _validate_admin,
    validate_basic_config as _validate_basic,
    validate_security_config as _validate_security,
    validate_external_services as _validate_external,
    validate_database_config as _validate_database,
    validate_redis_config as _validate_redis,
    check_email_connection,
)
from src.apps.install.api.initializer import execute_installation
from src.apps.install.api.config_manager import get_initial_form_data
from src.apps.install.api.install_state import INSTALLING_MARKER, InstallationStateUnavailable, is_system_installed
from src.apps.install.api.progress import get_install_progress
from src.apps.setting.models import Settings
from src.apps.install.api.runtime_config import (
    normalize_database_config,
    extract_s3_config,
    extract_tdengine_config,
    normalize_redis_config,
)
from src.util.cache_keys import (
    CACHE_KEY_INSTALL_ATTEMPTS,
    CACHE_KEY_INSTALL_SESSION_TOKEN,
    CACHE_TTL_INSTALL_TOKEN,
)
from src.util.Request import getClientIp
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_INSTALL_ADMIN_INVALID, MSG_INSTALL_ALREADY_INSTALLED, MSG_INSTALL_BASIC_INVALID, MSG_INSTALL_COMPLETED, MSG_INSTALL_CONFIG_MISSING, MSG_INSTALL_DATABASE_CONNECTION_FAILED, MSG_INSTALL_DATABASE_CREATE_FAILED, MSG_INSTALL_DATABASE_HAS_CONTENT, MSG_INSTALL_DATABASE_INVALID, MSG_INSTALL_EMAIL_TEST_FAILED, MSG_INSTALL_EMAIL_TEST_PASSED, MSG_INSTALL_EXTERNAL_INVALID, MSG_INSTALL_FAILED, MSG_INSTALL_S3_INVALID, MSG_INSTALL_NETWORK_TARGET_UNSAFE, MSG_INSTALL_REDIS_INVALID, MSG_INSTALL_SECURITY_INVALID, MSG_INSTALL_TDENGINE_INVALID, MSG_INSTALL_TOKEN_INVALID, MSG_INSTALL_TOO_MANY_ATTEMPTS, MSG_INSTALL_VALIDATION_FAILED, MSG_REQUEST_INVALID, MSG_VALIDATION_PASSED


class _NoAuth(BaseAuthentication):
    """用于安装前接口的 DRF 认证桩，禁用认证检查。"""

    def authenticate(self, request):
        """跳过认证并返回 None。

        Args:
            request: 传入的 DRF 请求对象。
        """
        return None


def _is_installed() -> bool:
    """返回系统是否已完成安装。

    Returns:
        已安装返回 True，否则返回 False。
    """
    return is_system_installed()


def _is_installing() -> bool:
    """检查数据库中是否存在进行中的安装锁标记。

    Returns:
        存在 ``INSTALLING_MARKER`` 时返回 True；不存在或查询异常时返回 False。
    """
    try:
        return Settings.objects.filter(key=INSTALLING_MARKER).exists()
    except Exception:
        return False


def _install_progress_payload() -> dict:
    """返回当前安装进度快照，失败时回退到空结构。

    Returns:
        系统安装会话的进度快照字典。
    """
    try:
        return get_install_progress()
    except Exception:
        return {
            "session_key": "system-install",
            "current_step": "",
            "current_status": "",
            "steps": [],
        }


def _install_status_payload() -> dict:
    """组装描述安装状态及基础站点配置的响应载荷。

    Returns:
        包含 ``installed``、``webSite_name``、``forceOTP_Bind``、``installing``
        与 ``progress`` 键的字典。
    """
    installed = _is_installed()
    from django.apps import apps
    from src.apps.setting.entity.Config import Config
    app_setting = apps.get_app_config("setting")
    try:
        config = Settings.load_config(Config())
        web_site_name = config.base.website_name.unwrap()
        force_otp = config.security.force_otp_bind.unwrap()
    except Exception:
        try:
            config = app_setting.get_config()
            web_site_name = config.base.website_name.unwrap()
            force_otp = config.security.force_otp_bind.unwrap()
        except Exception:
            web_site_name = ''
            force_otp = False
    return {
        "installed": installed,
        "webSite_name": web_site_name,
        "forceOTP_Bind": force_otp,
        "installing": _is_installing(),
        "progress": _install_progress_payload(),
    }


def _check_not_installed():
    """在系统已安装或安装状态不可判定时返回错误响应。

    Returns:
        被拦截时返回 403 或 503 API 响应，否则返回 None。
    """
    try:
        installed = _is_installed()
    except InstallationStateUnavailable:
        return api_fail(message='暂时无法确认安装状态，请稍后重试', code='INSTALL_STATE_UNAVAILABLE', http_status=503)
    if installed:
        return api_fail(message=i18n_text(MSG_INSTALL_ALREADY_INSTALLED, fallback="系统已安装，不能重复安装"), http_status=403)
    return None


def _require_method(request, method):
    """校验请求是否使用了预期的 HTTP 方法。

    Args:
        request: 传入的 HTTP 请求对象。
        method: 要求的大写 HTTP 方法名。

    Returns:
        方法不匹配时返回 ``HttpResponseNotAllowed``，否则返回 None。
    """
    if request.method != method:
        return HttpResponseNotAllowed([method])
    return None


def _install_token_cache_key(request) -> str:
    """返回当前安装来源 IP 对应的一次性安装会话 token 缓存 key。

    Args:
        request: 传入的 HTTP 请求对象。

    Returns:
        带来源 IP 作用域的 Redis 缓存键名。
    """
    return f"{CACHE_KEY_INSTALL_SESSION_TOKEN}:{getClientIp(request) or 'unknown'}"


def issue_install_token(request) -> str:
    """签发并缓存安装向导诊断接口使用的一次性会话 token。

    Args:
        request: 传入的 HTTP 请求对象。

    Returns:
        新生成的 URL 安全随机 token 字符串。
    """
    token = secrets.token_urlsafe(32)
    cache.set(_install_token_cache_key(request), token, timeout=CACHE_TTL_INSTALL_TOKEN)
    return token


def validate_install_token(request):
    """校验安装诊断接口的一次性会话 token。

    Args:
        request: 携带 ``X-Install-Token`` 请求头的 HTTP 请求对象。

    Returns:
        校验失败时返回 403 API 错误响应，否则返回 None。
    """
    provided = str(request.META.get('HTTP_X_INSTALL_TOKEN') or '').strip()
    expected = str(cache.get(_install_token_cache_key(request)) or '').strip()
    if not provided or not expected or not secrets.compare_digest(provided, expected):
        return api_fail(
            message=i18n_text(MSG_INSTALL_TOKEN_INVALID, fallback="安装会话已过期，请刷新安装页面后重试"),
            code="INSTALL_TOKEN_INVALID",
            http_status=403,
        )
    return None


def _is_loopback_client(request) -> bool:
    """判断安装请求是否来自与 Panel 同机的可信入口。

    官方 Docker 编排只有 Nginx 对外暴露 80/443，浏览器安装请求必然经
    反代到达（``REMOTE_ADDR`` 是 Nginx 容器内网 IP），仅按回环地址判定
    会让容器化部署的连接测试把全部容器内依赖（数据库/Redis/S3/TDengine）
    误判为 SSRF 风险而整页拒绝。``TrustedIngressMiddleware`` 已在请求链
    前置校验反代共享密钥并写入 ``HTTP_X_SM_TRUSTED_INGRESS_VERIFIED``；
    该标志成立时，请求来源等价于「与 Panel 同机部署的可信入口」，与
    本机调试（loopback 直连）同批豁免私网目标校验。标志由中间件常量
    写入，非客户端可伪造头（中间件会先剥掉客户端自带的同名头）。

    Args:
        request: 传入的 HTTP 请求对象。

    Returns:
        直接回环客户端或通过可信入口校验的请求返回 True。
    """
    try:
        if ipaddress.ip_address(getClientIp(request) or '').is_loopback:
            return True
    except ValueError:
        pass
    return (
        request.META.get(TRUSTED_INGRESS_VERIFIED_META_KEY, '')
        == TRUSTED_INGRESS_VERIFIED_VALUE
    )


def _parse_host_port(endpoint: str, *, default_port: int | None = None) -> tuple[str, int | None]:
    """从 URL 或 ``host:port`` 文本提取主机名与端口。

    Args:
        endpoint: 端点 URL 或 ``host:port`` 文本。
        default_port: ``endpoint`` 未指定端口时的回退端口。

    Returns:
        二元组 ``(主机名, 端口)``。
    """
    target = str(endpoint or '').strip()
    if not target:
        return '', None
    parsed = urlparse(target if '://' in target else f"//{target}")
    return parsed.hostname or '', parsed.port or default_port


def _unsafe_install_target_response(exc: SSRFBlockedError):
    """为被 SSRF 策略拦截的安装目标构造 400 错误响应。

    Args:
        exc: 描述拦截原因的 ``SSRFBlockedError`` 异常。

    Returns:
        错误码为 ``INSTALL_NETWORK_TARGET_UNSAFE`` 的 DRF 失败响应。
    """
    return api_fail(
        message=i18n_text(MSG_INSTALL_NETWORK_TARGET_UNSAFE, fallback=f"安装连接测试目标不安全：{exc}", detail=str(exc)),
        code="INSTALL_NETWORK_TARGET_UNSAFE",
        http_status=400,
    )


def _resolve_s3_endpoint(config: dict) -> ResolvedOutboundUrl:
    """校验并解析 S3 端点为固定 IP 的出站目标。

    Args:
        config: 规范化后的 S3 配置字典。

    Returns:
        解析并固定地址的出站 URL 对象。

    Raises:
        SSRFBlockedError: 端点为空、端口非法或目标被策略拦截时抛出。
    """
    endpoint = str(config.get('endpoint') or '').strip()
    try:
        host, port = _parse_host_port(endpoint, default_port=9000)
    except ValueError as exc:
        raise SSRFBlockedError(f"网络目标端口无效: {endpoint}") from exc
    if not host or port is None:
        raise SSRFBlockedError("S3 Endpoint 不能为空")
    resolved = resolve_outbound_host(host, port)
    scheme = 'https' if bool(config.get('secure')) else 'http'
    return ResolvedOutboundUrl(
        host=resolved.host,
        address=resolved.address,
        port=port,
        url=f"{scheme}://{endpoint}",
        scheme=scheme,
    )


def _pinned_host_copy(config: dict, target: ResolvedOutboundHost) -> dict:
    """返回将连接主机固定为已解析 IP 地址的配置副本。

    Args:
        config: 原始连接配置字典。
        target: 已解析的出站主机结果。

    Returns:
        ``host`` 与 ``_pinned_host`` 均设置为 ``target.address`` 的浅拷贝字典。
    """
    copied = dict(config)
    copied['host'] = target.address
    copied['_pinned_host'] = target.address
    return copied


def _prepare_install_network_targets(
    request,
    *,
    database_data: dict,
    redis_data: dict,
    s3_data: dict,
    tdengine_data: dict,
):
    """校验并固定安装诊断中每个真实连接的 DNS 结果。

    本机安装保留私网连通性，但远端安装绝不把用户提供的主机名直接交给连接库二次解析。

    Args:
        request: 传入的 HTTP 请求对象。
        database_data: 规范化后的数据库配置。
        redis_data: 规范化后的 Redis 配置。
        s3_data: 提取后的 S3 配置。
        tdengine_data: 提取后的 TDengine 配置。

    Returns:
        五元组 ``(错误响应, database, redis, s3, tdengine)``；全部目标合法时错误响应为 None。
    """
    database_probe = dict(database_data)
    redis_probe = dict(redis_data)
    s3_probe = dict(s3_data)
    tdengine_probe = dict(tdengine_data)
    if _is_loopback_client(request):
        return None, database_probe, redis_probe, s3_probe, tdengine_probe
    try:
        db_type = str(database_data.get('type') or 'sqlite').lower()
        if db_type != 'sqlite':
            target = resolve_outbound_host(
                str(database_data.get('host') or ''),
                database_data.get('port'),
            )
            database_probe = _pinned_host_copy(database_data, target)
        if redis_data:
            target = resolve_outbound_host(
                str(redis_data.get('host') or ''),
                redis_data.get('port'),
            )
            redis_probe = _pinned_host_copy(redis_data, target)
        if s3_data:
            s3_probe['_pinned_target'] = _resolve_s3_endpoint(s3_data)
        if tdengine_data and tdengine_data.get('url'):
            tdengine_probe['_pinned_target'] = resolve_outbound_url(str(tdengine_data['url']))
    except SSRFBlockedError as exc:
        return _unsafe_install_target_response(exc), database_probe, redis_probe, s3_probe, tdengine_probe
    return None, database_probe, redis_probe, s3_probe, tdengine_probe


def _prepare_install_email_target(request, data: dict):
    """为 SMTP/SMTPS 测试固定 DNS 结果，并保留原始域名供 TLS SNI 使用。

    Args:
        request: 传入的 HTTP 请求对象。
        data: 邮件测试配置字典。

    Returns:
        二元组 ``(错误响应, 邮件探测配置)``。
    """
    probe = dict(data)
    if _is_loopback_client(request):
        return None, probe
    try:
        host = str(data.get('email_host') or data.get('host') or '').strip()
        port = data.get('email_port') or data.get('port')
        target = resolve_outbound_host(host, port)
        probe['_pinned_host'] = target.address
    except SSRFBlockedError as exc:
        return _unsafe_install_target_response(exc), probe
    return None, probe


def status(request):
    """处理返回当前安装状态与进度的 GET 请求。

    Args:
        request: 传入的 HTTP 请求对象。

    Returns:
        包含状态载荷的 API 响应；状态不可判定时返回 503。
    """
    check = _require_method(request, 'GET')
    if check:
        return check
    try:
        payload = _install_status_payload()
    except InstallationStateUnavailable:
        return api_fail(message='暂时无法确认安装状态，请稍后重试', code='INSTALL_STATE_UNAVAILABLE', http_status=503)
    return api_success(data=payload)


def initial_data(request):
    """获取表单初始数据（环境变量 + 配置文件）。

    Args:
        request: 传入的 HTTP 请求对象。

    Returns:
        包含脱敏表单默认值及新签发安装令牌的 API 响应。
    """
    check = _require_method(request, 'GET')
    if check:
        return check

    blocked = _check_not_installed()
    if blocked:
        return blocked

    data = get_initial_form_data()
    data["install_token"] = issue_install_token(request)
    return api_success(data=data)


def check_env(request):
    """校验并探测数据库、Redis、S3 与 TDengine 配置的连通性。

    Args:
        request: 携带已校验环境载荷的 DRF 请求对象。

    Returns:
        包含各项服务连通性检测结果的 API 响应。
    """
    check = _require_method(request, 'POST')
    if check:
        return check

    blocked = _check_not_installed()
    if blocked:
        return blocked

    try:
        data = request.validated_data
    except (json.JSONDecodeError, Exception):
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="请求数据格式错误"))

    database_data = normalize_database_config(data.get('database'))
    redis_data = normalize_redis_config(data.get('redis'))
    s3_data = extract_s3_config(data)
    tdengine_data = extract_tdengine_config(data)

    blocked_target, database_probe, redis_probe, s3_probe, tdengine_probe = _prepare_install_network_targets(
        request,
        database_data=database_data,
        redis_data=redis_data,
        s3_data=s3_data,
        tdengine_data=tdengine_data,
    )
    if blocked_target:
        return blocked_target

    validations = [
        (_validate_database, database_data, "数据库配置"),
        (_validate_redis, redis_data, "Redis配置"),
        (_validate_external, s3_data, "S3存储配置"),
        (_validate_external, tdengine_data, "TDengine配置"),
    ]
    for validator, payload, label in validations:
        valid, msg = validator(payload)
        if not valid:
            return api_fail(
                message=i18n_text(MSG_INSTALL_VALIDATION_FAILED, fallback=f"{label}校验失败：{msg}", section=label, detail=msg),
            )

    checks = [
        ("数据库", test_database_connection(database_probe)),
        ("Redis", test_redis_connection(redis_probe)),
        ("S3存储", test_s3_connection(s3_probe)),
        ("TDengine", check_tdengine_connection(tdengine_probe)),
    ]
    results = [
        {"name": name, "status": "ok" if ok else "fail", "detail": detail}
        for name, (ok, detail) in checks
    ]

    return api_success(data=results)


def validate_admin(request):
    """校验安装向导提交的管理员账户数据。

    Args:
        request: 携带已校验管理员字段的 DRF 请求对象。

    Returns:
        指示校验通过或失败的 API 响应。
    """
    check = _require_method(request, 'POST')
    if check:
        return check

    blocked = _check_not_installed()
    if blocked:
        return blocked

    try:
        data = request.validated_data
    except (json.JSONDecodeError, Exception):
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="请求数据格式错误"))

    valid, msg = _validate_admin(data)
    if not valid:
        return api_fail(message=i18n_text(MSG_INSTALL_ADMIN_INVALID, fallback=msg, detail=msg))

    return api_success(message=i18n_text(MSG_VALIDATION_PASSED, fallback="校验通过"))


def validate_basic_config(request):
    """校验安装向导提交的基础站点配置。

    Args:
        request: 携带已校验站点字段的 DRF 请求对象。

    Returns:
        指示校验通过或失败的 API 响应。
    """
    check = _require_method(request, 'POST')
    if check:
        return check

    blocked = _check_not_installed()
    if blocked:
        return blocked

    try:
        data = request.validated_data
    except (json.JSONDecodeError, Exception):
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="请求数据格式错误"))

    valid, msg = _validate_basic(data)
    if not valid:
        return api_fail(message=i18n_text(MSG_INSTALL_BASIC_INVALID, fallback=msg, detail=msg))

    return api_success(message=i18n_text(MSG_VALIDATION_PASSED, fallback="校验通过"))


def validate_database(request):
    """校验安装向导提交的数据库配置。

    Args:
        request: 携带已校验数据库字段的 DRF 请求对象。

    Returns:
        指示校验通过或失败的 API 响应。
    """
    check = _require_method(request, 'POST')
    if check:
        return check

    blocked = _check_not_installed()
    if blocked:
        return blocked

    try:
        data = request.validated_data
    except (json.JSONDecodeError, Exception):
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="请求数据格式错误"))

    valid, msg = _validate_database(data)
    if not valid:
        return api_fail(message=i18n_text(MSG_INSTALL_DATABASE_INVALID, fallback=msg, detail=msg))

    return api_success(message=i18n_text(MSG_VALIDATION_PASSED, fallback="校验通过"))


def validate_redis(request):
    """校验安装向导提交的 Redis 配置。

    Args:
        request: 携带已校验 Redis 字段的 DRF 请求对象。

    Returns:
        指示校验通过或失败的 API 响应。
    """
    check = _require_method(request, 'POST')
    if check:
        return check

    blocked = _check_not_installed()
    if blocked:
        return blocked

    try:
        data = request.validated_data
    except (json.JSONDecodeError, Exception):
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="请求数据格式错误"))

    valid, msg = _validate_redis(data)
    if not valid:
        return api_fail(message=i18n_text(MSG_INSTALL_REDIS_INVALID, fallback=msg, detail=msg))

    return api_success(message=i18n_text(MSG_VALIDATION_PASSED, fallback="校验通过"))


def validate_security(request):
    """校验安装向导提交的安全策略配置。

    Args:
        request: 携带已校验安全字段的 DRF 请求对象。

    Returns:
        指示校验通过或失败的 API 响应。
    """
    check = _require_method(request, 'POST')
    if check:
        return check

    blocked = _check_not_installed()
    if blocked:
        return blocked

    try:
        data = request.validated_data
    except (json.JSONDecodeError, Exception):
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="请求数据格式错误"))

    valid, msg = _validate_security(data)
    if not valid:
        return api_fail(message=i18n_text(MSG_INSTALL_SECURITY_INVALID, fallback=msg, detail=msg))

    return api_success(message=i18n_text(MSG_VALIDATION_PASSED, fallback="校验通过"))


def test_email(request):
    """使用固定 DNS 解析后的地址发送测试邮件以验证 SMTP 配置。

    Args:
        request: 携带已校验邮件字段的 DRF 请求对象。

    Returns:
        指示测试邮件是否发送成功的 API 响应。
    """
    check = _require_method(request, 'POST')
    if check:
        return check

    blocked = _check_not_installed()
    if blocked:
        return blocked

    try:
        data = request.validated_data
    except (json.JSONDecodeError, Exception):
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="请求数据格式错误"))

    blocked_target, email_probe = _prepare_install_email_target(request, data)
    if blocked_target:
        return blocked_target

    success, msg = check_email_connection(email_probe)
    if not success:
        return api_fail(message=i18n_text(MSG_INSTALL_EMAIL_TEST_FAILED, fallback=msg, detail=msg))

    return api_success(message=i18n_text(MSG_INSTALL_EMAIL_TEST_PASSED, fallback=msg, detail=msg))


def validate_external_services(request):
    """校验邮件、S3 与 TDengine 等外部服务配置。

    Args:
        request: 携带已校验外部服务字段的 DRF 请求对象。

    Returns:
        指示校验通过或失败的 API 响应。
    """
    check = _require_method(request, 'POST')
    if check:
        return check

    blocked = _check_not_installed()
    if blocked:
        return blocked

    try:
        data = request.validated_data
    except (json.JSONDecodeError, Exception):
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="请求数据格式错误"))

    valid, msg = _validate_external(data)
    if not valid:
        return api_fail(message=i18n_text(MSG_INSTALL_EXTERNAL_INVALID, fallback=msg, detail=msg))

    return api_success(message=i18n_text(MSG_VALIDATION_PASSED, fallback="校验通过"))


def complete(request):
    """执行限流、参数校验、数据库检查并完成系统首次安装。

    Args:
        request: 携带完整安装载荷的 DRF 请求对象。

    Returns:
        指示安装成功或具体阻断原因的 API 响应。
    """
    check = _require_method(request, 'POST')
    if check:
        return check

    blocked = _check_not_installed()
    if blocked:
        return blocked

    ip = getClientIp(request)
    cache_key = f'{CACHE_KEY_INSTALL_ATTEMPTS}_{ip}'
    attempts = cache.get(cache_key, 0)
    if attempts >= 5:
        return api_fail(message=i18n_text(MSG_INSTALL_TOO_MANY_ATTEMPTS, fallback="安装尝试次数过多，请稍后再试"), http_status=429)
    cache.set(cache_key, attempts + 1, 3600)

    try:
        data = request.validated_data
    except (json.JSONDecodeError, Exception):
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="请求数据格式错误"))

    admin_data = data['admin']
    basic_data = data['basic']

    if not admin_data or not basic_data:
        return api_error(message=i18n_text(MSG_INSTALL_CONFIG_MISSING, fallback="缺少必要的配置数据"))

    valid, msg = _validate_admin(admin_data)
    if not valid:
        return api_fail(message=i18n_text(MSG_INSTALL_ADMIN_INVALID, fallback=f"管理员数据校验失败：{msg}", detail=msg))

    valid, msg = _validate_basic(basic_data)
    if not valid:
        return api_fail(message=i18n_text(MSG_INSTALL_BASIC_INVALID, fallback=f"站点配置校验失败：{msg}", detail=msg))

    database_data = normalize_database_config(data.get('database'))
    redis_data = normalize_redis_config(data.get('redis'))
    s3_data = extract_s3_config(data)
    tdengine_data = extract_tdengine_config(data)
    blocked_target, database_probe, redis_probe, _s3_probe, _tdengine_probe = _prepare_install_network_targets(
        request,
        database_data=database_data,
        redis_data=redis_data,
        s3_data=s3_data,
        tdengine_data=tdengine_data,
    )
    if blocked_target:
        return blocked_target
    if database_data:
        valid, msg = _validate_database(database_data)
        if not valid:
            return api_fail(message=i18n_text(MSG_INSTALL_DATABASE_INVALID, fallback=f"数据库配置校验失败：{msg}", detail=msg))

        db_type = database_data.get('type', 'sqlite')
        if db_type != 'sqlite':
            from src.apps.install.api.db_utils import check_db_content, create_database

            db_result = check_db_content(db_type, database_probe)

            if db_result.get('error'):
                return api_fail(
                    message=i18n_text(MSG_INSTALL_DATABASE_CONNECTION_FAILED, fallback=f"数据库连接失败：{db_result['error']}", detail=db_result['error']),
                    code="DB_CONNECTION_FAILED",
                )

            if not db_result.get('exists'):
                success, create_msg = create_database(db_type, database_probe)
                if not success:
                    return api_fail(message=i18n_text(MSG_INSTALL_DATABASE_CREATE_FAILED, fallback=f"自动创建数据库失败：{create_msg}", detail=create_msg))
            elif db_result.get('has_content'):
                if not data.get('confirm_use_existing_db'):
                    return api_fail(
                        message=i18n_text(MSG_INSTALL_DATABASE_HAS_CONTENT, fallback="数据库已有内容，需要确认"),
                        code="DB_HAS_CONTENT",
                        data={"tables": db_result['tables']},
                        http_status=409,
                    )

    if redis_data:
        valid, msg = _validate_redis(redis_data)
        if not valid:
            return api_fail(message=i18n_text(MSG_INSTALL_REDIS_INVALID, fallback=f"Redis配置校验失败：{msg}", detail=msg))

    # security 在 InstallCompleteSerializer 中为可选项，缺省时必须按未提供
    # 处理（与下方 external 的读取方式一致），裸索引会在前端省略安全设置
    # 时抛 KeyError 导致 500。
    security_data = data.get('security')
    if security_data:
        valid, msg = _validate_security(security_data)
        if not valid:
            return api_fail(message=i18n_text(MSG_INSTALL_SECURITY_INVALID, fallback=f"安全设置校验失败：{msg}", detail=msg))

    external_data = data.get('external') or {}
    if isinstance(external_data, dict) and external_data.get('email'):
        valid, msg = _validate_external(external_data.get('email'))
        if not valid:
            return api_fail(message=i18n_text(MSG_INSTALL_EXTERNAL_INVALID, fallback=f"外部服务校验失败：{msg}", detail=msg))
    elif external_data and not (external_data.get('s3') or external_data.get('minio') or external_data.get('tdengine')):
        valid, msg = _validate_external(external_data)
        if not valid:
            return api_fail(message=i18n_text(MSG_INSTALL_EXTERNAL_INVALID, fallback=f"外部服务校验失败：{msg}", detail=msg))

    if s3_data:
        valid, msg = _validate_external(s3_data)
        if not valid:
            return api_fail(message=i18n_text(MSG_INSTALL_S3_INVALID, fallback=f"S3存储配置校验失败：{msg}", detail=msg))

    if tdengine_data:
        valid, msg = _validate_external(tdengine_data)
        if not valid:
            return api_fail(message=i18n_text(MSG_INSTALL_TDENGINE_INVALID, fallback=f"TDengine配置校验失败：{msg}", detail=msg))

    runtime_connection_overrides = None
    if not _is_loopback_client(request):
        runtime_connection_overrides = {
            'database': database_probe,
            'redis': redis_probe,
        }
    if runtime_connection_overrides is None:
        success, msg = execute_installation(data)
    else:
        success, msg = execute_installation(
            data,
            runtime_connection_overrides=runtime_connection_overrides,
        )
    if not success:
        return api_fail(message=i18n_text(MSG_INSTALL_FAILED, fallback=msg, detail=msg))

    return api_success(message=i18n_text(MSG_INSTALL_COMPLETED, fallback=msg, detail=msg))
