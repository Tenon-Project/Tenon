"""Guard URL 路由。

路由前缀 ``api/guard/``。
"""
from django.urls import path

from src.apps.core.guard.api import views


urlpatterns = [
    path("preflight", views.preflight, name="guard-preflight"),
    path("confirm/<str:challenge_id>", views.confirm, name="guard-confirm"),
    path("confirmations", views.list_confirmations, name="guard-confirmations"),
    path(
        "confirmations/<uuid:confirmation_id>/cancel",
        views.cancel_confirmation,
        name="guard-confirmation-cancel",
    ),
    path(
        "confirmations/<uuid:confirmation_id>/reissue-link",
        views.reissue_confirmation_link,
        name="guard-confirmation-reissue-link",
    ),
    path(
        "confirmations/<uuid:confirmation_id>/undo",
        views.undo_confirmation,
        name="guard-confirmation-undo",
    ),
    path(
        "legacy-archives",
        views.legacy_archives,
        name="guard-legacy-archives",
    ),
    path(
        "channels/<str:channel>/callback",
        views.im_callback,
        name="guard-im-callback",
    ),
    path("requests", views.list_requests, name="guard-requests"),
    path(
        "requests/batch-vote",
        views.batch_vote,
        name="guard-request-batch-vote",
    ),
    path(
        "requests/<uuid:request_id>",
        views.request_detail,
        name="guard-request-detail",
    ),
    path("requests/<uuid:request_id>/vote", views.vote, name="guard-request-vote"),
    path(
        "requests/<uuid:request_id>/comments",
        views.comment,
        name="guard-request-comment",
    ),
    path(
        "requests/<uuid:request_id>/withdraw",
        views.withdraw,
        name="guard-request-withdraw",
    ),
    path(
        "requests/<uuid:request_id>/nudge",
        views.nudge,
        name="guard-request-nudge",
    ),
    path(
        "requests/<uuid:request_id>/revise",
        views.revise,
        name="guard-request-revise",
    ),
    path(
        "requests/<uuid:request_id>/transfer",
        views.transfer,
        name="guard-request-transfer",
    ),
    path(
        "requests/<uuid:request_id>/cosign",
        views.cosign,
        name="guard-request-cosign",
    ),
    path(
        "requests/<uuid:request_id>/break-glass",
        views.break_glass,
        name="guard-request-break-glass",
    ),
    path("grants", views.grants, name="guard-grants"),
    path("policies", views.policies, name="guard-policies"),
    path("settings", views.runtime_settings, name="guard-runtime-settings"),
    path("center-meta", views.center_meta, name="guard-center-meta"),
    path("presets", views.presets, name="guard-presets"),
    path(
        "presets/<str:preset>/diff",
        views.preset_diff_view,
        name="guard-preset-diff",
    ),
    path(
        "presets/<str:preset>/apply",
        views.preset_apply,
        name="guard-preset-apply",
    ),
    path("act/<str:ticket>", views.act, name="guard-act"),
    path("plugin-card", views.plugin_card, name="guard-plugin-card"),
    path(
        "automation/dry-assess",
        views.automation_dry_assess,
        name="guard-automation-dry-assess",
    ),
]
