"""Explicit host-owned transition: protect previously unbound training logs.

The five-rule v2 fence is frozen here, as is the reviewed nine-rule replacement.
`jobs/<uuid:job_id>/all` retains the exact authorizer and lease owner for bound
subscriptions; `optional` additionally reauthorizes previously unguarded
ordinary subscriptions. Stdout, stderr, and the two queue streams are additive.
No other plugin, rule set, or future contract is eligible for replacement.
"""
from django.db import migrations, transaction


# Immutable fingerprints computed by the canonical host compiler when this
# migration was authored. Never consult a mutable plugin manifest at runtime.
_V2 = frozenset((
    "a7a96e2ba5a7171dbe997d91ad2da0f8aa8443f5cad59f2380647f071699aa27",
    "a807a47236f9b0ed645b892faaec06d708f5804aecbb941447834cd10115055b",
    "bb72d1467aa1f260a49191ac39e537e9c3644e387c22043a1cd6b422a12fc840",
    "d648ecfda003cb396c84e49a2d1c7be675e4be9d4e6b96569a94e00ee4eb0092",
    "e4227008b748e412c5d400581fd36d4152e3fd7e25f45d69246947bd8387a4c3",
))
_V3 = (_V2 - {"bb72d1467aa1f260a49191ac39e537e9c3644e387c22043a1cd6b422a12fc840"}) | frozenset((
    "d29703c09ee22efffb671fa68750136f38bfaa171ffa14e93a3699ba5abdd493",
    "a154d140091d0d2c6f0a607357fae1a5f364daf406140df8f5789a5050353fe9",
    "e63415a9f1d57b0e7ad04e3eaf22aa21f24f70c0ed8cc6fc0bc50aa785870baa",
    "605026c7351ffb5059469f5584cc69fc73def6431dbfcb6f0920f07f6881b408",
    "fc59be5ea6817b91914026781d60b5d41a5ce0a276332071fee802751fc945dc",
))


def upgrade_training_log_contract(apps, schema_editor):
    plugin_model = apps.get_model("plugin", "Plugin")
    contract_model = apps.get_model("plugin", "PluginStreamAuthorizationContract")
    alias = schema_editor.connection.alias
    with transaction.atomic(using=alias):
        # Same lock order as persist_stream_contract, protecting against a
        # simultaneous loader/restart. An old process subsequently attempting to
        # admit v2 is rejected by the unchanged general monotonic contract.
        plugin = plugin_model.objects.using(alias).select_for_update().filter(name="training-core").first()
        if plugin is None:
            return  # Fresh installation: the ordinary loader admits its first fence.
        contract = contract_model.objects.using(alias).select_for_update().filter(plugin_id=plugin.pk).first()
        if contract is None:
            return  # Never-loaded installation: no previous declaration to replace.
        raw = contract.fingerprints
        if type(raw) is not list or any(type(item) is not str for item in raw) or len(raw) != len(set(raw)):
            raise RuntimeError("training-core stream contract malformed; migration stopped")
        previous = frozenset(raw)
        if previous == _V3:
            return  # Idempotent: a preflight/retry cannot change an admitted contract.
        if previous != _V2:
            raise RuntimeError("training-core stream contract does not match reviewed v2; migration stopped")
        contract.fingerprints = sorted(_V3)
        contract.save(using=alias, update_fields=["fingerprints"])


class Migration(migrations.Migration):
    dependencies = [("plugin", "0036_host_grant_installation")]
    operations = [
        # Intentionally irreversible: downgrading would restore an unguarded
        # log path and discard admitted protection. Rollback images must retain
        # the new policy and authorizers; a code-only rollback never rewrites it.
        migrations.RunPython(upgrade_training_log_contract, reverse_code=None),
    ]
