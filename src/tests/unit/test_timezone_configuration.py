from django.conf import settings


def test_project_enables_timezone_aware_datetimes():
    assert settings.USE_TZ is True
