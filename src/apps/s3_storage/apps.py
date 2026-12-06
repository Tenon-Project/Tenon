from django.apps import AppConfig


class S3StorageConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.s3_storage'
    verbose_name = 'S3存储降级'
