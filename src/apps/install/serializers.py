from rest_framework import serializers
from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer


class DatabaseConfigSerializer(serializers.Serializer):
    """安装时提交的数据库连接配置序列化器。"""

    type = serializers.ChoiceField(
        choices=("sqlite", "mysql", "oceanbase", "postgresql"),
        required=False,
        default="sqlite",
        help_text="安装时数据库类型",
    )
    host = serializers.CharField(required=False, allow_blank=True, help_text="安装时数据库主机地址")
    port = serializers.IntegerField(required=False, min_value=1, max_value=65535, help_text="安装时数据库端口")
    user = serializers.CharField(required=False, allow_blank=True, help_text="安装时数据库用户名")
    password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="安装时数据库密码")
    name = serializers.CharField(required=False, allow_blank=True, help_text="安装时数据库名称")
    url = serializers.CharField(required=False, allow_blank=True, help_text="安装时数据库连接 URL")
    prefix = serializers.CharField(required=False, allow_blank=True, help_text="安装时数据库表名前缀")


class RedisConfigSerializer(serializers.Serializer):
    """安装时提交的 Redis 连接配置序列化器。"""

    host = serializers.CharField(required=False, allow_blank=True, help_text="安装时 Redis 主机地址")
    port = serializers.IntegerField(required=False, min_value=1, max_value=65535, help_text="安装时 Redis 端口")
    password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="安装时 Redis 密码")
    db = serializers.IntegerField(required=False, min_value=0, help_text="安装时 Redis 数据库编号")
    url = serializers.CharField(required=False, allow_blank=True, help_text="安装时 Redis 连接 URL")


class AdminConfigSerializer(serializers.Serializer):
    """初始管理员账户信息序列化器。"""

    username = serializers.CharField(
        required=True,
        allow_blank=False,
        min_length=3,
        max_length=20,
        help_text="初始化管理员用户名",
    )
    password = serializers.CharField(required=True, allow_blank=False, write_only=True, help_text="初始化管理员密码")
    confirm_password = serializers.CharField(
        required=False,
        allow_blank=True,
        write_only=True,
        help_text="初始化管理员确认密码",
    )
    email = serializers.EmailField(required=True, allow_blank=False, help_text="初始化管理员邮箱")
    real_name = serializers.CharField(required=True, allow_blank=False, max_length=50, help_text="初始化管理员真实姓名")


class BasicConfigSerializer(serializers.Serializer):
    """安装时提交的基础站点设置序列化器。"""

    website_name = serializers.CharField(required=True, allow_blank=False, max_length=50, help_text="初始化站点名称")
    website_url = serializers.CharField(required=False, allow_blank=True, help_text="初始化站点访问地址")


class SecurityConfigSerializer(serializers.Serializer):
    """初始安全策略配置序列化器。"""

    password_level = serializers.IntegerField(
        required=False,
        min_value=1,
        max_value=4,
        default=2,
        help_text="初始化密码强度等级",
    )
    login_error_count = serializers.IntegerField(
        required=False,
        min_value=1,
        max_value=100,
        default=5,
        help_text="初始化允许连续登录失败次数",
    )
    login_expiry = serializers.IntegerField(
        required=False,
        min_value=1,
        max_value=1440,
        default=1,
        help_text="初始化登录失败锁定时长",
    )
    auth_code_length = serializers.IntegerField(
        required=False,
        min_value=4,
        max_value=16,
        default=8,
        help_text="初始化邮箱验证码长度",
    )
    auth_code_timeout = serializers.IntegerField(
        required=False,
        min_value=1,
        max_value=60,
        default=5,
        help_text="初始化邮箱验证码有效时长",
    )
    auth_code_resend_interval = serializers.IntegerField(
        required=False,
        min_value=10,
        max_value=300,
        default=60,
        help_text="初始化邮箱验证码重发间隔",
    )
    force_otp_bind = serializers.BooleanField(required=False, help_text="初始化是否强制绑定 OTP")


class EmailConfigSerializer(serializers.Serializer):
    """SMTP 邮件配置及测试发送参数序列化器。"""

    email_host = serializers.CharField(required=False, allow_blank=True, help_text="安装邮件服务器地址")
    email_port = serializers.IntegerField(required=False, min_value=1, max_value=65535, help_text="安装邮件服务器端口")
    email_username = serializers.CharField(required=False, allow_blank=True, help_text="安装邮件账号用户名")
    email_password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="安装邮件账号密码")
    email_ssl = serializers.BooleanField(required=False, default=True, help_text="安装邮件是否启用 SSL")
    email_from_address = serializers.EmailField(required=False, allow_blank=True, help_text="安装邮件发件地址")
    email_from_name = serializers.CharField(required=False, allow_blank=True, help_text="安装邮件发件人名称")
    test_recipient = serializers.EmailField(required=False, allow_blank=True, help_text="安装邮件测试收件人")


class S3ConfigSerializer(serializers.Serializer):
    """S3 兼容对象存储配置序列化器。"""

    endpoint = serializers.CharField(required=False, allow_blank=True, help_text="安装 S3 存储内部访问地址")
    public_endpoint = serializers.CharField(required=False, allow_blank=True, help_text="安装 S3 存储公网访问地址")
    access_key = serializers.CharField(required=False, allow_blank=True, help_text="安装 S3 存储 Access Key")
    secret_key = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="安装 S3 存储 Secret Key")
    bucket = serializers.CharField(required=False, allow_blank=True, help_text="安装 S3 存储桶名称")
    secure = serializers.BooleanField(required=False, help_text="安装 S3 存储内部访问是否启用 HTTPS")
    public_secure = serializers.BooleanField(required=False, help_text="安装 S3 存储公网访问是否启用 HTTPS")


class TDengineConfigSerializer(serializers.Serializer):
    """TDengine REST 连接与数据保留策略序列化器。"""

    url = serializers.CharField(required=False, allow_blank=True, help_text="安装 TDengine REST 地址")
    user = serializers.CharField(required=False, allow_blank=True, help_text="安装 TDengine 用户名")
    password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="安装 TDengine 密码")
    database = serializers.CharField(required=False, allow_blank=True, help_text="安装 TDengine 数据库名称")
    keep_days = serializers.IntegerField(required=False, min_value=1, help_text="安装 TDengine 数据保留天数")


class ContainerRegistryConfigSerializer(serializers.Serializer):
    """容器镜像仓库配置序列化器。"""

    host = serializers.CharField(required=False, allow_blank=True, help_text="安装镜像仓库主机")
    scheme = serializers.CharField(required=False, allow_blank=True, help_text="安装镜像仓库访问协议")
    service_url = serializers.CharField(required=False, allow_blank=True, help_text="安装镜像仓库服务地址")
    storage_prefix = serializers.CharField(required=False, allow_blank=True, help_text="安装镜像仓库存储前缀")
    username = serializers.CharField(required=False, allow_blank=True, help_text="安装镜像仓库用户名")
    password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="安装镜像仓库密码")


class ExternalServicesSerializer(serializers.Serializer):
    """嵌套或旧版扁平格式外部服务配置序列化器。"""

    email = EmailConfigSerializer(required=False, allow_null=True, help_text="安装外部邮件服务配置")
    s3 = S3ConfigSerializer(required=False, allow_null=True, help_text="安装外部 S3 存储服务配置")
    minio = S3ConfigSerializer(required=False, allow_null=True, help_text="旧字段名兼容：安装外部 S3 存储服务配置")
    tdengine = TDengineConfigSerializer(required=False, allow_null=True, help_text="安装外部 TDengine 服务配置")
    container_registry = ContainerRegistryConfigSerializer(required=False, allow_null=True, help_text="安装外部镜像仓库配置")
    endpoint = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的 S3 存储内部访问地址")
    public_endpoint = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的 S3 存储公网访问地址")
    access_key = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的 S3 存储 Access Key")
    secret_key = serializers.CharField(
        required=False,
        allow_blank=True,
        write_only=True,
        help_text="兼容格式的 S3 存储 Secret Key",
    )
    bucket = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的 S3 存储桶名称")
    secure = serializers.BooleanField(required=False, help_text="兼容格式的 S3 存储内部访问是否启用 HTTPS")
    public_secure = serializers.BooleanField(required=False, help_text="兼容格式的 S3 存储公网访问是否启用 HTTPS")
    url = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的 TDengine REST 地址")
    user = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的 TDengine 用户名")
    password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="兼容格式的 TDengine 密码")
    database = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的 TDengine 数据库名称")
    keep_days = serializers.IntegerField(required=False, min_value=1, help_text="兼容格式的 TDengine 数据保留天数")
    registry_host = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的镜像仓库主机")
    registry_scheme = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的镜像仓库访问协议")
    registry_service_url = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的镜像仓库服务地址")
    registry_storage_prefix = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的镜像仓库存储前缀")
    registry_username = serializers.CharField(required=False, allow_blank=True, help_text="兼容格式的镜像仓库用户名")
    registry_password = serializers.CharField(
        required=False,
        allow_blank=True,
        write_only=True,
        help_text="兼容格式的镜像仓库密码",
    )

    def to_internal_value(self, data):
        """对旧版扁平载荷直接透传，对嵌套载荷执行常规校验。

        Args:
            data: 原始请求载荷映射。

        Returns:
            校验后或原样透传的字典。
        """
        if data and not any(key in data for key in ("email", "s3", "minio", "tdengine")):
            return dict(data)
        return super().to_internal_value(data)


class InstallCheckEnvSerializer(serializers.Serializer):
    """环境连通性检测请求序列化器。"""

    database = DatabaseConfigSerializer(required=False, allow_null=True, help_text="安装环境检测数据库配置")
    redis = RedisConfigSerializer(required=False, allow_null=True, help_text="安装环境检测 Redis 配置")
    s3 = S3ConfigSerializer(required=False, allow_null=True, help_text="安装环境检测 S3 存储配置")
    minio = S3ConfigSerializer(required=False, allow_null=True, help_text="旧字段名兼容：安装环境检测 S3 存储配置")
    tdengine = TDengineConfigSerializer(required=False, allow_null=True, help_text="安装环境检测 TDengine 配置")
    external = ExternalServicesSerializer(required=False, allow_null=True, help_text="安装环境检测外部服务配置")


class InstallCompleteSerializer(InstallCheckEnvSerializer):
    """完成最终安装提交的请求序列化器。"""

    admin = AdminConfigSerializer(required=True, help_text="安装完成时管理员配置")
    basic = BasicConfigSerializer(required=True, help_text="安装完成时基础站点配置")
    security = SecurityConfigSerializer(required=False, help_text="安装完成时安全配置")
    confirm_use_existing_db = serializers.BooleanField(required=False, default=False, help_text="是否确认使用已有数据库")


class InstallInitialDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """安装向导预填初始表单数据的响应序列化器。"""

    admin = AdminConfigSerializer(required=False, help_text="安装初始化管理员配置")
    basic = BasicConfigSerializer(required=False, help_text="安装初始化站点配置")
    database = DatabaseConfigSerializer(required=False, help_text="安装初始化数据库配置")
    redis = RedisConfigSerializer(required=False, help_text="安装初始化 Redis 配置")
    security = SecurityConfigSerializer(required=False, help_text="安装初始化安全配置")
    external = ExternalServicesSerializer(required=False, help_text="安装初始化外部服务配置")
    s3 = S3ConfigSerializer(required=False, help_text="安装初始化 S3 存储配置")
    minio = S3ConfigSerializer(required=False, help_text="旧字段名兼容：安装初始化 S3 存储配置")
    tdengine = TDengineConfigSerializer(required=False, help_text="安装初始化 TDengine 配置")
    container_registry = ContainerRegistryConfigSerializer(required=False, help_text="安装初始化镜像仓库配置")


class InstallEnvCheckItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """单项环境检测结果的响应序列化器。"""

    name = serializers.CharField(required=False, allow_blank=True, help_text="环境检测项名称")
    status = serializers.CharField(required=False, allow_blank=True, help_text="环境检测项状态")
    detail = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="环境检测项详情")


class InstallDatabaseHasContentSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """非空数据库中已有表名列表的响应序列化器。"""

    tables = serializers.ListField(
        child=serializers.CharField(help_text="已存在的数据表名称"),
        required=False,
        allow_empty=True,
        help_text="已有数据表名称列表",
    )


class InstallStatusDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """系统安装状态与进度快照的响应序列化器。"""

    installed = serializers.BooleanField(required=False, help_text="系统是否已完成安装")
    installing = serializers.BooleanField(required=False, help_text="系统安装是否正在进行")
    webSite_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="站点名称")
    forceOTP_Bind = serializers.BooleanField(required=False, help_text="是否强制绑定 OTP")
    progress = serializers.DictField(required=False, help_text="安装步骤进度快照")


InstallStatusResponseSerializer = response_serializer(
    "InstallStatusResponseSerializer",
    InstallStatusDataSerializer,
    data_help_text="安装状态与前端站点配置",
    module=__name__,
)
InstallInitialDataResponseSerializer = response_serializer(
    "InstallInitialDataResponseSerializer",
    InstallInitialDataSerializer,
    data_help_text="安装初始化配置数据",
    module=__name__,
)
InstallEnvCheckResponseSerializer = response_serializer(
    "InstallEnvCheckResponseSerializer",
    InstallEnvCheckItemSerializer,
    list_data=True,
    data_help_text="安装环境检测结果列表数据",
    module=__name__,
)
InstallDatabaseHasContentResponseSerializer = response_serializer(
    "InstallDatabaseHasContentResponseSerializer",
    InstallDatabaseHasContentSerializer,
    data_help_text="数据库已有内容检测数据",
    module=__name__,
)
InstallMessageResponseSerializer = response_serializer(
    "InstallMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="安装操作返回信息"),
    module=__name__,
)
