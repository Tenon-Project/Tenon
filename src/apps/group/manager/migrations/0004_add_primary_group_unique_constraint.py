from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('manager', '0003_groupaccesspolicy_nodegroupmembership_and_more'),
    ]

    operations = [
        migrations.AddConstraint(
            model_name='nodegroupmembership',
            constraint=models.UniqueConstraint(
                fields=('node',),
                condition=models.Q(primary=True),
                name='uniq_primary_group_per_node',
            ),
        ),
    ]
