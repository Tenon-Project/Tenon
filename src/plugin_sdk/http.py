"""HTTP request/response types exposed through the plugin SDK."""

from django.http import HttpRequest, HttpResponse, JsonResponse  # noqa: F401

__all__ = ["HttpRequest", "HttpResponse", "JsonResponse"]
