import re
import smtplib
import socket
from email.mime.text import MIMEText
from email.header import Header
from urllib.parse import urlparse

from Tenon.table_prefix import is_valid_table_prefix
from src.util.logger import Log
from src.util.passwordUtils import verifyPasswordRules


def validate_database_config(data: dict) -> tuple[bool, str]:
    """校验数据库配置。

    Args:
        data: 数据库配置字典。

    Returns:
        二元组 ``(是否合法, 错误消息)``。
    """
    if not data:
        return False, "请求数据不能为空"

    db_type = data['type'] if data.get('type') is not None else 'sqlite'
    if db_type not in ('sqlite', 'mysql', 'oceanbase', 'postgresql'):
        return False, "不支持的数据库类型"

    prefix_valid, prefix_msg = is_valid_table_prefix(data.get('prefix', ''))
    if not prefix_valid:
        return False, prefix_msg

    if db_type == 'sqlite':
        return True, ""

    host = data['host'] if data.get('host') is not None else ''.strip()
    port = data['port']
    user = data['user'] if data.get('user') is not None else ''.strip()
    name = data['name'] if data.get('name') is not None else ''.strip()

    if not host:
        return False, "数据库主机不能为空"
    if not port or not isinstance(port, int) or port < 1 or port > 65535:
        return False, "数据库端口必须在1-65535之间"
    if not user:
        return False, "数据库用户名不能为空"
    if not name:
        return False, "数据库名不能为空"
    if not re.match(r'^[a-zA-Z0-9_]+$', name):
        return False, "数据库名只能包含字母、数字和下划线"

    return True, ""


def validate_redis_config(data: dict) -> tuple[bool, str]:
    """校验 Redis 配置。

    Args:
        data: Redis 配置字典。

    Returns:
        二元组 ``(是否合法, 错误消息)``。
    """
    if not data:
        return True, ""

    host = data['host'] if data.get('host') is not None else ''.strip()
    port = data['port']

    if not host:
        return False, "Redis 主机不能为空"
    if not port or not isinstance(port, int) or port < 1 or port > 65535:
        return False, "Redis 端口必须在1-65535之间"

    return True, ""


def validate_admin_data(data: dict) -> tuple[bool, str]:
    """校验初始管理员账户数据。

    Args:
        data: 管理员账户字段字典。

    Returns:
        二元组 ``(是否合法, 错误消息)``。
    """
    if not data:
        return False, "请求数据不能为空"

    username = data['username'] if data.get('username') is not None else ''.strip()
    password = data['password'] if data.get('password') is not None else ''
    confirm_password = data.get('confirm_password')
    email = data['email'] if data.get('email') is not None else ''.strip()
    real_name = data['real_name'] if data.get('real_name') is not None else ''.strip()

    if not username:
        return False, "用户名不能为空"
    if len(username) < 3 or len(username) > 20:
        return False, "用户名长度需在3-20个字符之间"
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        return False, "用户名只能包含字母、数字和下划线"

    if not password:
        return False, "密码不能为空"
    match, rule_desc = verifyPasswordRules(password, level=2)
    if not match:
        return False, f"密码不符合安全要求：{rule_desc}"

    if confirm_password is not None and password != confirm_password:
        return False, "两次输入的密码不一致"

    if not email:
        return False, "邮箱不能为空"
    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        return False, "邮箱格式不正确"

    if not real_name:
        return False, "真实姓名不能为空"
    if len(real_name) > 50:
        return False, "真实姓名长度不能超过50个字符"
    if re.search(r'[<>"\'&]', real_name):
        return False, "真实姓名包含非法字符"

    return True, ""


def validate_basic_config(data: dict) -> tuple[bool, str]:
    """校验基础站点配置字段。

    Args:
        data: 包含站点名称和可选 URL 的配置字典。

    Returns:
        二元组 ``(是否合法, 错误消息)``。
    """
    if not data:
        return False, "请求数据不能为空"

    website_name = data['website_name'] if data.get('website_name') is not None else ''.strip()
    website_url = data['website_url'] if data.get('website_url') is not None else ''.strip()

    if not website_name:
        return False, "站点名称不能为空"
    if len(website_name) > 50:
        return False, "站点名称长度不能超过50个字符"
    if re.search(r'[<>"\'&]', website_name):
        return False, "站点名称包含非法字符"

    if website_url:
        parsed = urlparse(website_url)
        if parsed.scheme not in ('http', 'https'):
            return False, "站点URL必须以 http:// 或 https:// 开头"
        if not parsed.netloc:
            return False, "站点URL格式不正确"

    return True, ""


def validate_security_config(data: dict) -> tuple[bool, str]:
    """校验安全策略阈值与超时配置。

    Args:
        data: 安全配置字典。

    Returns:
        二元组 ``(是否合法, 错误消息)``。
    """
    if not data:
        return False, "请求数据不能为空"

    password_level = data['password_level'] if data.get('password_level') is not None else 2
    login_error_count = data['login_error_count'] if data.get('login_error_count') is not None else 5
    login_expiry = data['login_expiry'] if data.get('login_expiry') is not None else 1
    auth_code_length = data['auth_code_length'] if data.get('auth_code_length') is not None else 8
    auth_code_timeout = data['auth_code_timeout'] if data.get('auth_code_timeout') is not None else 5
    auth_code_resend_interval = data['auth_code_resend_interval'] if data.get('auth_code_resend_interval') is not None else 60

    if not isinstance(password_level, int) or password_level < 1 or password_level > 4:
        return False, "密码安全等级必须在1-4之间"

    if not isinstance(login_error_count, int) or login_error_count < 1 or login_error_count > 100:
        return False, "登录失败次数限制必须在1-100之间"

    if not isinstance(login_expiry, int) or login_expiry < 1 or login_expiry > 1440:
        return False, "限制登录时长必须在1-1440分钟之间"

    if not isinstance(auth_code_length, int) or auth_code_length < 4 or auth_code_length > 16:
        return False, "验证码长度必须在4-16之间"

    if not isinstance(auth_code_timeout, int) or auth_code_timeout < 1 or auth_code_timeout > 60:
        return False, "验证码超时时间必须在1-60分钟之间"

    if not isinstance(auth_code_resend_interval, int) or auth_code_resend_interval < 10 or auth_code_resend_interval > 300:
        return False, "验证码重发间隔必须在10-300秒之间"

    return True, ""


def validate_external_services(data: dict) -> tuple[bool, str]:
    """校验邮件、S3 与 TDengine 等外部服务配置。

    Args:
        data: 嵌套或扁平结构的外部服务配置字典。

    Returns:
        二元组 ``(是否合法, 错误消息)``。
    """
    if not data:
        return True, ""

    if any(key in data for key in ('s3', 'minio', 'tdengine', 'email')):
        for section in ('email', 's3', 'minio', 'tdengine'):
            section_data = data.get(section)
            if section_data:
                valid, msg = validate_external_services(section_data)
                if not valid:
                    return valid, msg
        return True, ""

    email_host = data['email_host'] if data.get('email_host') is not None else ''.strip()
    if email_host:
        email_port = data['email_port']
        email_username = data['email_username'] if data.get('email_username') is not None else ''.strip()
        email_password = data['email_password'] if data.get('email_password') is not None else ''
        email_from_address = data['email_from_address'] if data.get('email_from_address') is not None else ''.strip()

        if not email_port or not isinstance(email_port, int) or email_port < 1 or email_port > 65535:
            return False, "邮件端口必须在1-65535之间"
        if not email_username:
            return False, "邮件用户名不能为空"
        if not email_password:
            return False, "邮件密码不能为空"
        if email_from_address and not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email_from_address):
            return False, "发件人邮箱格式不正确"

    s3_endpoint = data['endpoint'] if data.get('endpoint') is not None else ''.strip()
    if s3_endpoint:
        s3_access_key = data['access_key'] if data.get('access_key') is not None else ''.strip()
        s3_secret_key = data['secret_key'] if data.get('secret_key') is not None else ''
        s3_bucket = data['bucket'] if data.get('bucket') is not None else ''.strip()

        if not s3_access_key:
            return False, "S3存储 Access Key不能为空"
        if not s3_secret_key:
            return False, "S3存储 Secret Key不能为空"
        if not s3_bucket:
            return False, "S3存储 Bucket不能为空"
        if not re.match(r'^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$', s3_bucket):
            return False, "S3存储 Bucket名称格式不正确"
    elif any(data.get(key) for key in ('access_key', 'secret_key', 'bucket')):
        return False, "S3存储 Endpoint不能为空"

    tdengine_url = data['url'] if data.get('url') is not None else ''.strip()
    if tdengine_url:
        parsed = urlparse(tdengine_url)
        if parsed.scheme not in ('http', 'https'):
            return False, "TDengine URL必须以 http:// 或 https:// 开头"
        if not parsed.netloc:
            return False, "TDengine URL格式不正确"

        tdengine_user = data['user'] if data.get('user') is not None else ''.strip()
        tdengine_database = data['database'] if data.get('database') is not None else ''.strip()

        if not tdengine_user:
            return False, "TDengine用户名不能为空"
        if not tdengine_database:
            return False, "TDengine数据库名不能为空"
        if not re.match(r'^[a-zA-Z0-9_]+$', tdengine_database):
            return False, "TDengine数据库名只能包含字母、数字和下划线"

    return True, ""


def check_email_connection(params: dict) -> tuple[bool, str]:
    """通过发送测试邮件验证 SMTP/SMTPS 连通性。

    Args:
        params: SMTP 连接参数及测试收件人邮箱字典。

    Returns:
        二元组 ``(是否成功, 消息)``。
    """
    email_host = params.get('email_host', '').strip()
    pinned_address = str(params.get('_pinned_host') or '').strip()
    email_port = params.get('email_port')
    email_username = params.get('email_username', '').strip()
    email_password = params.get('email_password', '')
    email_ssl = params.get('email_ssl', True)
    email_from_address = params.get('email_from_address', '').strip()
    email_from_name = params.get('email_from_name', '').strip()
    test_recipient = params.get('test_recipient', '').strip()

    if not email_host:
        return False, "邮件服务器地址不能为空"
    if not email_port:
        return False, "邮件端口不能为空"
    if not email_username:
        return False, "邮件用户名不能为空"
    if not email_password:
        return False, "邮件密码不能为空"
    if not test_recipient:
        return False, "测试收件邮箱不能为空"
    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', test_recipient):
        return False, "测试收件邮箱格式不正确"

    stp = None
    try:
        if pinned_address:
            if email_ssl:
                from src.apps.install.services.connection_tests import _PinnedSMTPSSL
                stp = _PinnedSMTPSSL(email_host, int(email_port), pinned_address=pinned_address, timeout=10)
            else:
                from src.apps.install.services.connection_tests import _PinnedSMTP
                stp = _PinnedSMTP(email_host, int(email_port), pinned_address=pinned_address, timeout=10)
        elif email_ssl:
            stp = smtplib.SMTP_SSL(host=email_host, port=int(email_port), timeout=10)
        else:
            stp = smtplib.SMTP(host=email_host, port=int(email_port), timeout=10)
            stp.starttls()

        stp.login(email_username, email_password)

        from_addr = email_from_address or email_username
        from_name_str = email_from_name or from_addr

        msg = MIMEText('Tenon 安装向导测试邮件，邮件配置成功。', _charset='utf-8')
        msg['Subject'] = Header('【Tenon】邮件配置测试', charset='utf-8')
        msg['From'] = Header(f"{from_name_str}<{from_addr}>", charset='utf-8')
        msg['To'] = test_recipient

        stp.send_message(msg)
        return True, "测试邮件发送成功"

    except smtplib.SMTPAuthenticationError:
        return False, "邮件认证失败，请检查用户名和密码"
    except (ConnectionRefusedError, OSError) as e:
        return False, f"连接邮件服务器失败：{e}"
    except socket.timeout:
        return False, "连接邮件服务器超时"
    except smtplib.SMTPException as e:
        return False, f"邮件发送失败：{e}"
    except Exception as e:
        return False, f"邮件测试失败：{type(e).__name__}: {e}"
    finally:
        if stp:
            try:
                stp.quit()
            except Exception as exc:
                Log.warning(f"关闭 SMTP 连接失败: {exc}")
