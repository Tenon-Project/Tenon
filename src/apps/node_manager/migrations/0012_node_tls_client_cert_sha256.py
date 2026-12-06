from django.db import migrations, models


class Migration(migrations.Migration):
    """为节点增加可轮换的 mTLS 客户端证书绑定。"""

    dependencies = [
        ("node_manager", "0011_node_remote_install"),
    ]

    operations = [
        migrations.AddField(
            model_name="node",
            name="tls_client_cert_sha256",
            field=models.CharField(
                blank=True,
                default="",
                max_length=64,
                verbose_name="节点 mTLS 客户端证书 SHA-256 指纹",
            ),
        ),
    ]
