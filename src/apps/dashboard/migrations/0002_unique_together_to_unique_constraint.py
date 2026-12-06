"""Convert unique_together to UniqueConstraint (Django 5.2 compatibility)."""

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('dashboard', '0001_initial'),
    ]

    operations = [
        migrations.AlterUniqueTogether(
            name='dashboardconfig',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='dashboardconfig',
            constraint=models.UniqueConstraint(fields=('user', 'name'), name='uniq_dashboard_user_name'),
        ),
    ]
