"""Convert unique_together to UniqueConstraint (Django 5.2 compatibility)."""

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('container_image', '0005_container_image_push_session_purpose'),
    ]

    operations = [
        migrations.AlterUniqueTogether(
            name='containerimage',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='containerimage',
            constraint=models.UniqueConstraint(fields=('repository', 'tag', 'architecture'), name='uniq_image_repo_tag_arch'),
        ),
        migrations.AlterUniqueTogether(
            name='containerimageartifact',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='containerimageartifact',
            constraint=models.UniqueConstraint(fields=('image', 'file_name'), name='uniq_image_file'),
        ),
    ]
