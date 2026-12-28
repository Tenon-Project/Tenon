"""Gitea 启动器前端契约测试，校验 SSO 跳转与状态处理规范。"""
from __future__ import annotations
from src.tests.plugin_modules import plugin_paths_for

from pathlib import Path


PLUGIN_ROOT = plugin_paths_for(__file__).root
FRONTEND = PLUGIN_ROOT / "frontend"


def test_gitea_launcher_uses_the_scoped_client_and_form_post_sso() -> None:
    """校验启动器使用受限客户端并以表单 POST 完成 SSO 跳转。"""
    page = (FRONTEND / "GiteaLauncher.vue").read_text(encoding="utf-8")
    api = (FRONTEND / "composables/useGiteaApi.ts").read_text(encoding="utf-8")
    sso = (FRONTEND / "composables/giteaSso.ts").read_text(encoding="utf-8")

    assert "inject<GiteaHttpClient | null>('httpClient'" in api
    assert "import axios" not in page + api
    assert "localStorage" not in page + api + sso
    assert "sessionStorage" not in page + api + sso
    assert "window.open" not in page + api + sso
    assert "ticket = validateSsoTicket(response)" in page
    assert "submitSsoTicket(ticket)" in page
    assert "searchParams.get('project_id')" in page
    assert "searchParams.get('next')" in page
    assert "next_path: nextPath" in page
    assert "...(projectId !== null ? { project_id: projectId } : {})" in page
    assert "decoded.startsWith('//')" in page
    assert "searchParams.getAll(key).length !== 1" in page
    assert "['project_id', 'next'].includes(key)" in page
    assert "decodeURIComponent(decoded)" in page
    assert "'/api/" not in page + api
    assert "onBeforeUnmount" in page
    assert "request.signal.aborted || activeRequest !== request" in page
    assert "signal?.throwIfAborted()" in api
    assert "client.post(url, data, { signal })" in api
    assert "error.response.data.message" not in api
    assert "return error.message" not in api
    assert "host?.notify" not in api
    assert "form.method = 'POST'" in sso
    assert "input.name = 'ticket'" in sso
    assert "form.submit()" in sso
    assert "URLSearchParams" not in sso
    assert "url.pathname === '/_panel_sso'" in sso
    assert "(?:[A-Za-z0-9._~-]+\\/)+_panel_sso" in sso
    assert "url.protocol === 'https:'" in sso
    assert "url.protocol === 'http:' && isLoopbackHost" in sso


def test_gitea_launcher_has_loading_error_retry_and_responsive_states() -> None:
    """校验启动器具备加载、错误、重试与响应式状态。"""
    page = (FRONTEND / "GiteaLauncher.vue").read_text(encoding="utf-8")

    assert "onMounted(openGitea)" in page
    assert ':loading="busy"' in page
    assert 'v-if="errorMessage"' in page
    assert '@click="openGitea"' in page
    assert '@click="cancelOpening"' in page
    assert "useGiteaI18n()" in page
    assert 'aria-live="polite"' in page
    assert "@media (max-width: 600px)" in page
