from gitea_local_access import LocalOnlyApplication
from Tenon.asgi import application as panel_application


application = LocalOnlyApplication(panel_application)
