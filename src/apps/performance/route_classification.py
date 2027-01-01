"""基于模块 manifest 与插件路由声明的 HTTP 请求准入分类器。

约束：
- 宿主不写任何特定业务或训练专用路径分支。
- 分类完全由各 app 的 ``ModuleManifest.routes[].admission_class`` 与
  插件注册表 ``register_api_route(..., admission_class=...)`` 声明驱动。
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from typing import Iterable

from src.apps.core.contracts.modules import AdmissionClass, ModuleManifest

_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_CONVERTER_PATTERNS = {
    "uuid": r"[0-9a-fA-F-]{36}",
    "int": r"[0-9]+",
    "slug": r"[-a-zA-Z0-9_]+",
    "str": r"[^/]+",
    "path": r".+",
}
_DJANGO_PARAM_RE = re.compile(r"<(?:([a-zA-Z_]+):)?([a-zA-Z_][a-zA-Z0-9_]*)>")


def is_plugin_static_path(path: str) -> bool:
    """判断路径是否为插件静态资源入口 ``/api/plugins/<id>/static/...``。"""
    if not path.startswith("/api/plugins/"):
        return False
    parts = path.split("/", 5)
    return len(parts) >= 5 and bool(parts[3]) and parts[4] == "static"


def _compile_django_route_regex(full_pattern: str) -> re.Pattern[str]:
    """将 Django 风格路径模式编译为整行匹配正则。"""
    chunks: list[str] = ["^"]
    pos = 0
    for match in _DJANGO_PARAM_RE.finditer(full_pattern):
        chunks.append(re.escape(full_pattern[pos:match.start()]))
        conv = match.group(1) or "str"
        chunks.append(_CONVERTER_PATTERNS.get(conv, r"[^/]+"))
        pos = match.end()
    chunks.append(re.escape(full_pattern[pos:]))
    chunks.append(r"/?$")
    return re.compile("".join(chunks))


@dataclass(frozen=True)
class _ManifestRule:
    prefix: str
    exact: bool
    methods: frozenset[str]
    admission_class: AdmissionClass


@dataclass(frozen=True)
class _PluginRouteRule:
    plugin_id: str
    regex: re.Pattern[str]
    methods: frozenset[str]
    admission_class: AdmissionClass


class RouteAdmissionClassifier:
    """显式聚合模块与插件路由声明，将请求映射到准入车道。"""

    def __init__(self, manifests: Iterable[ModuleManifest] | None = None):
        self._lock = threading.Lock()
        self._manifest_rules: tuple[_ManifestRule, ...] = ()
        self._manifest_loaded = False
        self._explicit_manifests = tuple(manifests) if manifests is not None else None
        self._plugin_rules_cache: dict[str, tuple[_PluginRouteRule, ...]] = {}
        self._plugin_snapshot_sig: dict[str, tuple] = {}

    def _ensure_manifest_rules(self) -> tuple[_ManifestRule, ...]:
        if self._manifest_loaded:
            return self._manifest_rules
        with self._lock:
            if self._manifest_loaded:
                return self._manifest_rules
            manifests = self._explicit_manifests
            if manifests is None:
                try:
                    from src.apps.core.modules.loader import load_module_manifests

                    manifests = load_module_manifests()
                except Exception:
                    manifests = ()
            rules: list[_ManifestRule] = []
            for manifest in manifests:
                for route in manifest.routes:
                    if route.admission_class == "standard":
                        continue
                    raw = "/" + str(route.path or "").lstrip("/")
                    if not raw or raw == "/":
                        continue
                    methods = frozenset(m.upper() for m in (route.methods or ()))
                    exact = not raw.endswith("/")
                    rules.append(
                        _ManifestRule(
                            prefix=raw,
                            exact=exact,
                            methods=methods,
                            admission_class=route.admission_class,
                        )
                    )
            # 最长路径前缀优先匹配，精确路由优先于前缀路由
            rules.sort(key=lambda item: (len(item.prefix), item.exact), reverse=True)
            self._manifest_rules = tuple(rules)
            self._manifest_loaded = True
            return self._manifest_rules

    def _plugin_rules_for(self, plugin_id: str) -> tuple[_PluginRouteRule, ...]:
        try:
            from src.apps.plugin.core.registry import PluginRegistry

            all_routes = PluginRegistry().get_all_api_routes()
        except Exception:
            return ()
        plugin_routes = all_routes.get(plugin_id)
        if not plugin_routes:
            return ()
        sig = tuple(
            (item["path"], tuple(item.get("methods") or ()))
            for item in plugin_routes if item.get("admission_class") == "heavy"
        )
        with self._lock:
            if self._plugin_snapshot_sig.get(plugin_id) == sig:
                return self._plugin_rules_cache[plugin_id]
            self._plugin_snapshot_sig[plugin_id] = sig
            compiled: list[_PluginRouteRule] = []
            for item in plugin_routes:
                admission = str(item.get("admission_class") or "standard").lower()
                if admission != "heavy":
                    continue
                rel = str(item.get("path") or "").lstrip("/")
                full = f"/api/plugins/{plugin_id}/{rel}"
                methods = frozenset(str(m).upper() for m in (item.get("methods") or ()))
                compiled.append(
                    _PluginRouteRule(
                        plugin_id=plugin_id,
                        regex=_compile_django_route_regex(full),
                        methods=methods,
                        admission_class="heavy",
                    )
                )
            frozen = tuple(compiled)
            self._plugin_rules_cache[plugin_id] = frozen
            return frozen

    def classify(self, method: str, path: str) -> str:
        """返回请求归属的准入车道：plugin_static / write / base / heavy / standard。"""
        upper_method = str(method or "GET").upper()
        clean_path = str(path or "")

        if is_plugin_static_path(clean_path):
            return "plugin_static"

        if upper_method not in _READ_METHODS:
            return "write"

        # 优先匹配插件注册表声明的重查询路由
        if clean_path.startswith("/api/plugins/"):
            parts = clean_path.split("/", 4)
            if len(parts) >= 4 and parts[3]:
                for rule in self._plugin_rules_for(parts[3]):
                    if rule.methods and upper_method not in rule.methods:
                        continue
                    if rule.regex.match(clean_path):
                        return rule.admission_class

        # 再匹配宿主模块 manifest 声明的路由类别（base / heavy）
        for rule in self._ensure_manifest_rules():
            if rule.methods and upper_method not in rule.methods:
                continue
            if rule.exact:
                if clean_path == rule.prefix or clean_path.rstrip("/") == rule.prefix.rstrip("/"):
                    return rule.admission_class
            elif clean_path.startswith(rule.prefix) or clean_path == rule.prefix.rstrip("/"):
                return rule.admission_class

        return "standard"

    def invalidate(self) -> None:
        with self._lock:
            self._plugin_rules_cache.clear()
            self._plugin_snapshot_sig = ()


_DEFAULT_CLASSIFIER = RouteAdmissionClassifier()


def get_route_admission_classifier() -> RouteAdmissionClassifier:
    return _DEFAULT_CLASSIFIER


def classify_http_request(method: str, path: str) -> str:
    return _DEFAULT_CLASSIFIER.classify(method, path)
