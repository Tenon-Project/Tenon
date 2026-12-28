"""本地 E2E 的 ASGI 入口，将面板应用包装为仅回环可访问。"""
from gitea_local_access import LocalOnlyApplication
from Tenon.asgi import application as panel_application


application = LocalOnlyApplication(panel_application)
