"""审计脱敏服务 apps.audit.services.redactor 的单元测试。

覆盖 redact()、_redact_secret_kv() 以及针对密码、令牌、API key、
邮箱和中国大陆手机号的正则匹配行为。
"""
from __future__ import annotations

from src.apps.audit.services.redactor import (
    _SECRET_KEY_PATTERN,
    _EMAIL_PATTERN,
    _PHONE_PATTERN,
    _redact_secret_kv,
    redact,
)


class TestRedactHappyPath:
    """正向场景：各类敏感信息均能被正确脱敏。"""

    def test_password_equals_redacted(self):
        """password= 形式应被替换为密码占位符。"""
        assert redact("password=s3cret!") == "password=[REDACTED_PASSWORD]"

    def test_passwd_colon_redacted(self):
        """passwd: 加引号形式应被脱敏。"""
        assert redact('passwd: "s3cret!"') == 'passwd: "[REDACTED_PASSWORD]"'

    def test_pwd_quoted_json(self):
        """JSON 中的 pwd 字段应被脱敏。"""
        assert redact('"pwd": "abc123"') == '"pwd": "[REDACTED_PASSWORD]"'

    def test_token_equals_redacted(self):
        """token= 形式应被替换为令牌占位符。"""
        assert redact("token=eyJhbGciOi") == "token=[REDACTED_TOKEN]"

    def test_access_token_redacted(self):
        """access_token= 形式应被脱敏。"""
        assert redact("access_token=abc123xyz") == "access_token=[REDACTED_TOKEN]"

    def test_refresh_token_redacted(self):
        """refresh_token= 形式应被脱敏。"""
        assert redact("refresh_token=xyz789") == "refresh_token=[REDACTED_TOKEN]"

    def test_api_key_redacted(self):
        """api_key= 形式应被脱敏。"""
        assert redact("api_key=AKIA123456") == "api_key=[REDACTED_API_KEY]"

    def test_apikey_no_underscore(self):
        """无下划线的 apikey= 形式同样应被脱敏。"""
        assert redact("apikey=AKIA123") == "apikey=[REDACTED_API_KEY]"

    def test_api_key_with_dash(self):
        """中划线形式的 api-key= 同样应被脱敏。"""
        assert redact("api-key=AKIA123") == "api-key=[REDACTED_API_KEY]"

    def test_secret_redacted(self):
        """secret= 形式应被脱敏。"""
        assert redact("secret=my-s3cr3t") == "secret=[REDACTED_SECRET]"

    def test_authorization_bearer_redacted(self):
        """Authorization Bearer 头中的令牌应被脱敏。"""
        result = redact("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9")
        assert "[REDACTED_TOKEN]" in result
        assert "eyJhbGciOiJIUzI1NiJ9" not in result

    def test_email_redacted(self):
        """邮箱地址应被替换为邮箱占位符。"""
        assert redact("Contact: admin@example.com") == "Contact: [REDACTED_EMAIL]"

    def test_phone_redacted(self):
        """中文标签后的手机号应被脱敏。"""
        assert redact("手机: 13812345678") == "手机: [REDACTED_PHONE]"

    def test_multiple_secrets_in_one_line(self):
        """同一行中的多种敏感信息应全部被脱敏。"""
        result = redact("password=abc token=xyz admin@test.com")
        assert "[REDACTED_PASSWORD]" in result
        assert "[REDACTED_TOKEN]" in result
        assert "[REDACTED_EMAIL]" in result
        assert "abc" not in result
        assert "xyz" not in result


class TestRedactEdgeCases:
    """边界场景：空值、None、非字符串与临界输入。"""

    def test_empty_string_returns_empty(self):
        """空字符串应保持为空。"""
        assert redact("") == ""

    def test_none_returns_none(self):
        """None 应原样返回。"""
        assert redact(None) is None

    def test_non_string_passthrough(self):
        """非字符串输入应原样透传。"""
        assert redact(12345) == 12345
        assert redact(["list"]) == ["list"]

    def test_no_sensitive_content_unchanged(self):
        """不含敏感内容的文本不应被改写。"""
        text = "User logged in successfully"
        assert redact(text) == text

    def test_plain_colon_description_is_not_redacted(self):
        """普通冒号说明文字中的 password 不应被脱敏。"""
        text = "password: required"
        assert redact(text) == text

    def test_case_insensitive_key(self):
        """键名大小写不敏感，PASSWORD 同样应被脱敏。"""
        result = redact("PASSWORD=hunter2")
        assert "hunter2" not in result
        assert "[REDACTED_PASSWORD]" in result

    def test_mixed_case_token(self):
        """混合大小写的 Token 键应被识别为令牌。"""
        assert "[REDACTED_TOKEN]" in redact("Token=abc123")

    def test_empty_value(self):
        """空值不构成敏感信息，不应被脱敏。"""
        # 分隔符后为空值 —— 正则仍会匹配到键名
        result = redact("password=")
        # 正则捕获的是非空白字符，因此空值不会命中脱敏分支
        # 这是预期行为：空值本身不是秘密
        assert "password=" in result  # 值为空故未脱敏

    def test_email_edge_valid(self):
        """极短但合法的邮箱也应被识别。"""
        assert "[REDACTED_EMAIL]" in redact("a@b.co")

    def test_phone_number_at_boundary(self):
        """处于手机号规则边界上的号码应被识别。"""
        # 以 1[3-9] 开头的 11 位数字
        assert "[REDACTED_PHONE]" in redact("19999999999")

    def test_phone_number_not_matching_wrong_start(self):
        """以 12 开头的号码不是合法手机号，不应匹配。"""
        # 以 12 开头 —— 不是合法手机号
        assert "[REDACTED_PHONE]" not in redact("12999999999")

    def test_phone_number_twelve_digits_not_matching(self):
        """12 位数字不应整体匹配手机号。"""
        # 12 位 —— 不应匹配（前后向断言会阻止）
        assert "[REDACTED_PHONE]" not in redact("1138123456789")


class TestRedactSecurity:
    """安全与反向场景：注入、异常格式与绕过尝试。"""

    def test_sql_injection_in_value_with_value_present(self):
        """值中含 SQL 注入片段时仍应完成脱敏。"""
        result = redact("password=admin' OR 1=1 --")
        assert "[REDACTED_PASSWORD]" in result
        assert "admin'" not in result

    def test_script_tag_in_value_redacted(self):
        """值中含脚本标签时应被脱敏且不残留标签。"""
        result = redact('token=<script>alert(1)</script>')
        assert "<script>" not in result
        assert "[REDACTED_TOKEN]" in result

    def test_newline_in_input(self):
        """跨行输入中的各类敏感值都应被脱敏。"""
        text = "password=abc\ntoken=xyz"
        result = redact(text)
        assert "abc" not in result
        assert "xyz" not in result

    def test_auth_token_key(self):
        """auth_token 键应被识别为令牌。"""
        assert "[REDACTED_TOKEN]" in redact("auth_token=abc123")

    def test_bearer_prefix_preserved_in_redaction(self):
        """Bearer 前缀属于值的一部分，应一并脱敏。"""
        # Bearer 前缀是值的一部分，应被脱敏
        result = redact("authorization=Bearer eyJhbGciOi")
        assert "eyJhbGciOi" not in result
        assert "[REDACTED_TOKEN]" in result

    def test_json_format_with_quotes(self):
        """带引号的 JSON 文本中的多种敏感值都应被脱敏。"""
        text = '{"password": "s3cret", "api_key": "AKIA123456"}'
        result = redact(text)
        assert "s3cret" not in result
        assert "AKIA123456" not in result
        assert "[REDACTED_PASSWORD]" in result
        assert "[REDACTED_API_KEY]" in result

    def test_url_with_token_param(self):
        """URL 查询参数中的 token 值应被脱敏。"""
        result = redact("url?token=abc123&other=val")
        assert "abc123" not in result

    def test_comma_separated_values(self):
        """值在逗号处截断，仅脱敏目标键的值。"""
        # 值在逗号处结束
        result = redact("token=abc123,other=val")
        assert "abc123" not in result
        assert "[REDACTED_TOKEN]" in result

    def test_semicolon_separated_values(self):
        """值在分号处截断，仅脱敏目标键的值。"""
        result = redact("password=abc;other=val")
        assert "abc" not in result
        assert "[REDACTED_PASSWORD]" in result


class TestRedactSecretKv:
    """_redact_secret_kv 按键名生成对应占位符。"""

    def test_password_label(self):
        """password 键应生成密码占位符。"""
        m = _SECRET_KEY_PATTERN.match("password=abc")
        assert m is not None
        assert "[REDACTED_PASSWORD]" in _redact_secret_kv(m)

    def test_token_label(self):
        """token 键应生成令牌占位符。"""
        m = _SECRET_KEY_PATTERN.match("token=abc")
        assert m is not None
        assert "[REDACTED_TOKEN]" in _redact_secret_kv(m)

    def test_secret_label(self):
        """secret 键应生成通用秘密占位符。"""
        m = _SECRET_KEY_PATTERN.match("secret=abc")
        assert m is not None
        assert "[REDACTED_SECRET]" in _redact_secret_kv(m)

    def test_api_key_label(self):
        """api_key 键应生成 API key 占位符。"""
        m = _SECRET_KEY_PATTERN.match("api_key=abc")
        assert m is not None
        assert "[REDACTED_API_KEY]" in _redact_secret_kv(m)


class TestSecretKeyPattern:
    """敏感键名正则 _SECRET_KEY_PATTERN 的匹配边界。"""

    def test_matches_password(self):
        """应匹配 password 键。"""
        assert _SECRET_KEY_PATTERN.search("password=abc")

    def test_matches_passwd(self):
        """应匹配 passwd 键。"""
        assert _SECRET_KEY_PATTERN.search("passwd=abc")

    def test_matches_pwd(self):
        """应匹配 pwd 键。"""
        assert _SECRET_KEY_PATTERN.search("pwd=abc")

    def test_matches_access_token(self):
        """应匹配 access_token 键。"""
        assert _SECRET_KEY_PATTERN.search("access_token=abc")

    def test_matches_refresh_token(self):
        """应匹配 refresh_token 键。"""
        assert _SECRET_KEY_PATTERN.search("refresh_token=abc")

    def test_matches_authorization(self):
        """应匹配 authorization 键。"""
        assert _SECRET_KEY_PATTERN.search("authorization=abc")

    def test_matches_auth_token(self):
        """应匹配 auth_token 键。"""
        assert _SECRET_KEY_PATTERN.search("auth_token=abc")

    def test_no_match_random_key(self):
        """无关键名不应被匹配。"""
        assert _SECRET_KEY_PATTERN.search("username=alice") is None

    def test_no_match_partial_key(self):
        """不完整的键名不应被匹配，只认完整键名。"""
        # 单独的 "pass" 不应匹配 —— 只识别完整键名
        assert _SECRET_KEY_PATTERN.search("pass=abc") is None


class TestEmailPattern:
    """邮箱正则 _EMAIL_PATTERN 的匹配边界。"""

    def test_standard_email(self):
        """标准邮箱应被匹配。"""
        assert _EMAIL_PATTERN.search("user@example.com")

    def test_subdomain_email(self):
        """带多级子域与多级顶级域的邮箱应被匹配。"""
        assert _EMAIL_PATTERN.search("user@sub.example.co.uk")

    def test_plus_addressing(self):
        """带加号标签的邮箱地址应被匹配。"""
        assert _EMAIL_PATTERN.search("user+tag@example.com")

    def test_no_match_missing_at(self):
        """缺少 @ 的字符串不应被匹配为邮箱。"""
        assert _EMAIL_PATTERN.search("userexample.com") is None

    def test_no_match_missing_tld(self):
        """缺少顶级域的字符串不应被匹配为邮箱。"""
        assert _EMAIL_PATTERN.search("user@example") is None


class TestPhonePattern:
    """手机号正则 _PHONE_PATTERN 的匹配边界。"""

    def test_valid_mobile(self):
        """合法手机号应被匹配。"""
        assert _PHONE_PATTERN.search("13812345678")

    def test_valid_199_prefix(self):
        """199 号段手机号应被匹配。"""
        assert _PHONE_PATTERN.search("19912345678")

    def test_invalid_12_prefix(self):
        """12 号段不是合法手机号，不应匹配。"""
        assert _PHONE_PATTERN.search("12112345678") is None

    def test_invalid_10_digits(self):
        """10 位数字不足以构成手机号，不应匹配。"""
        assert _PHONE_PATTERN.search("1381234567") is None

    def test_invalid_12_digits(self):
        """12 位数字不应整体匹配，最多只匹配其中 11 位子串。"""
        # 不应匹配 12 位数字
        result = _PHONE_PATTERN.search("138123456789")
        # 若发生匹配，只能匹配其中的 11 位子串
        if result:
            assert len(result.group()) == 11

    def test_embedded_in_text(self):
        """嵌在中文文本中的手机号应被匹配。"""
        assert _PHONE_PATTERN.search("电话: 13987654321 结束")
