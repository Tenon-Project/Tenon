from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('message', '0011_browserpushsubscription')]

    operations = [
        migrations.AddField(
            model_name='browserpushsubscription',
            name='show_preview',
            field=models.BooleanField(default=False),
        ),
    ]
