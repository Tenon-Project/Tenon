import re

from django.http import HttpRequest
from rest_framework.request import Request


DEFAULT_LOCALE = "zh-CN"
SUPPORTED_LOCALES = ("zh-CN", "zh-TW", "en", "ja")


def normalize_locale(locale: str | None) -> str:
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
    if not key:
        return fallback
    locale = normalize_locale(locale)
    messages = catalog.get(key) or {}
    template = messages.get(locale) or messages.get(DEFAULT_LOCALE) or fallback
    return format_i18n_template(template, params)


_SAFE_REQUEST_ID_RE = re.compile(r"[^a-zA-Z0-9_.:-]")


def normalize_request_id(request_id: str | None, max_length: int = 64) -> str:
    request_id = (request_id or "").strip()
    if not request_id:
        return ""
    return _SAFE_REQUEST_ID_RE.sub("", request_id)[:max_length]
