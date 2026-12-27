import re

from django.http import HttpRequest
from rest_framework.request import Request


DEFAULT_LOCALE = "zh-CN"
SUPPORTED_LOCALES = ("zh-CN", "zh-TW", "en", "ja")


def normalize_locale(locale: str | None) -> str:
    """将语言区域标识规范化为平台支持的语言代码。

    Args:
        locale: 原始语言标签（如 ``zh_TW``、``en-US`` 或 ``None``）。

    Returns:
        规范化后的语言代码；不支持或为空时回退至 ``DEFAULT_LOCALE``。
    """
    if not locale:
        return DEFAULT_LOCALE
    normalized = str(locale).strip().replace("_", "-")
    lower = normalized.lower()
    if lower.startswith("zh-hant") or lower in ("zh-tw", "zh-hk", "zh-mo"):
        return "zh-TW"
    if lower.startswith("zh"):
        return "zh-CN"
    if lower.startswith("ja"):
        return "ja"
    if lower.startswith("en"):
        return "en"
    return normalized if normalized in SUPPORTED_LOCALES else DEFAULT_LOCALE


def get_request_locale(request) -> str:
    """从查询参数或 ``Accept-Language`` 请求头解析请求语言。

    Args:
        request: Django 或 DRF 请求对象。

    Returns:
        规范化后的目标语言代码。
    """
    query_locale = None
    if isinstance(request, Request):
        query_locale = request.query_params.get("lang") or request.query_params.get("locale")
    elif isinstance(request, HttpRequest):
        query_locale = request.GET.get("lang") or request.GET.get("locale")
    if query_locale:
        return normalize_locale(query_locale)

    header = request.META.get("HTTP_ACCEPT_LANGUAGE", "")
    if not header:
        return DEFAULT_LOCALE

    languages = []
    for item in header.split(","):
        item = item.strip()
        if not item:
            continue
        lang, weight = item, 1.0
        if ";q=" in item:
            lang, raw_weight = item.split(";q=", 1)
            try:
                weight = float(raw_weight)
            except ValueError:
                weight = 0.0
        languages.append((weight, lang.strip()))

    if not languages:
        return DEFAULT_LOCALE
    languages.sort(reverse=True)
    return normalize_locale(languages[0][1])


def format_i18n_template(template: str, params: dict | None = None) -> str:
    """安全使用参数字典格式化国际化文案模板。

    Args:
        template: 待格式化的文案模板字符串。
        params: 可选的模板占位参数字典。

    Returns:
        格式化后的文本；模板为空返回 ``""``，参数不匹配时原样返回模板。
    """
    if not template:
        return ""
    try:
        return template.format(**(params or {}))
    except (KeyError, IndexError, ValueError):
        return template


def translate_from_catalog(
        catalog: dict,
        key: str | None,
        locale: str | None = None,
        params: dict | None = None,
        fallback: str = "",
) -> str:
    """从多语言文案目录按键与语言解析并格式化文本。

    Args:
        catalog: 消息键到 ``{locale: template}`` 的目录字典。
        key: 目标消息键。
        locale: 可选的目标语言标签。
        params: 可选的模板格式化参数。
        fallback: 未找到对应文案时使用的兜底模板。

    Returns:
        翻译并格式化后的文案字符串。
    """
    if not key:
        return fallback
    locale = normalize_locale(locale)
    messages = catalog.get(key) or {}
    template = messages.get(locale) or messages.get(DEFAULT_LOCALE) or fallback
    return format_i18n_template(template, params)


_SAFE_REQUEST_ID_RE = re.compile(r"[^a-zA-Z0-9_.:-]")


def normalize_request_id(request_id: str | None, max_length: int = 64) -> str:
    """过滤请求 ID 中的非法字符并按最大长度截断。

    Args:
        request_id: 原始请求 ID 字符串。
        max_length: 允许的最大字符长度。

    Returns:
        清理并截断后的安全请求 ID，为空时返回 ``""``。
    """
    request_id = (request_id or "").strip()
    if not request_id:
        return ""
    return _SAFE_REQUEST_ID_RE.sub("", request_id)[:max_length]
