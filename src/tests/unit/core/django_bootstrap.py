import os


def bootstrap_django() -> None:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")
    os.environ.setdefault("SKIP_READY_DB_ACCESS", "1")

    import django
    from django.apps import apps

    if not apps.ready:
        django.setup()

