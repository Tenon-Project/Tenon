from django.db import migrations
from django.utils import timezone


CORE_SETTING_MAPPINGS = (
    ("plugin.2fa-core.enabled", "two_factor.enabled", "True"),
    ("plugin.2fa-core.preferred_provider", "two_factor.preferred_provider", "totp"),
    ("plugin.captcha-core.enabled", "captcha.enabled", "True"),
    ("plugin.captcha-core.provider", "captcha.provider", "traditional"),
    ("plugin.captcha-core.trigger_after_failures", "captcha.trigger_after_failures", "1"),
    ("plugin.oauth2-core.enabled", "oauth2.enabled", "True"),
    ("plugin.oauth2-core.auto_create_user", "oauth2.auto_create_user", "True"),
    ("plugin.oauth2-core.default_permission_group", "oauth2.default_permission_group", "普通用户(user)"),
    ("plugin.oauth2-core.frontend_callback_url", "oauth2.frontend_callback_url", ""),
    ("plugin.oauth2-core.state_ttl_seconds", "oauth2.state_ttl_seconds", "600"),
    ("oauth2.default_role", "oauth2.default_permission_group", "普通用户(user)"),
)

NEW_SETTING_DEFAULTS = (
    ("two_factor.enabled", "True"),
    ("two_factor.preferred_provider", "totp"),
    ("captcha.enabled", "True"),
    ("captcha.provider", "traditional"),
    ("captcha.trigger_after_failures", "1"),
    ("oauth2.enabled", "True"),
    ("oauth2.auto_create_user", "True"),
    ("oauth2.default_permission_group", "普通用户(user)"),
    ("oauth2.frontend_callback_url", ""),
    ("oauth2.state_ttl_seconds", "600"),
    ("oauth2.login_ticket_ttl_seconds", "300"),
)


def restore_core_capability_settings(apps, schema_editor):
    """正向：将 2FA、验证码与 OAuth2 等核心能力设置从旧插件键恢复为系统设置键。"""
    Settings = apps.get_model("setting", "Settings")
    defaults_by_key = dict(NEW_SETTING_DEFAULTS)
    now = timezone.now()

    for new_key, default_value in NEW_SETTING_DEFAULTS:
        Settings.objects.get_or_create(
            Settings=new_key,
            defaults={
                "value": default_value,
                "verify": "",
                "use_verify": False,
                "lastModifiedTime": now,
            },
        )

    for old_key, new_key, default_value in CORE_SETTING_MAPPINGS:
        old_row = Settings.objects.filter(Settings=old_key).first()
        if old_row is None:
            continue
        new_row, _ = Settings.objects.get_or_create(
            Settings=new_key,
            defaults={
                "value": defaults_by_key.get(new_key, default_value),
                "verify": "",
                "use_verify": False,
                "lastModifiedTime": now,
            },
        )
        if str(new_row.value) in ("", str(default_value)):
            new_row.value = old_row.value
            new_row.lastModifiedTime = now
            new_row.save(update_fields=["value", "lastModifiedTime"])

    old_keys = [old_key for old_key, _, _ in CORE_SETTING_MAPPINGS]
    Settings.objects.filter(Settings__in=old_keys).delete()


class Migration(migrations.Migration):
    """把核心能力设置从插件键迁移回系统设置键并删除旧键。"""

    dependencies = [
        ("setting", "0012_alter_settings_lastmodifieduser"),
    ]

    operations = [
        migrations.RunPython(restore_core_capability_settings, migrations.RunPython.noop),
    ]
