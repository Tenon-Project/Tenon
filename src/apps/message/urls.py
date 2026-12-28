from django.urls import path
from src.apps.message import views
from src.apps.message.api.browser_push import BrowserPushAPIView
from src.apps.message.event_stream import MessageNotificationStreamSSEView

urlpatterns = [
    path('browser-push', BrowserPushAPIView.as_view(), name='message-browser-push'),
    path('stream/sse', MessageNotificationStreamSSEView.as_view(), name='message-stream-sse'),
    path('meta', views.MessageMetaAPIView.as_view(), name='message-meta'),
    path('unread', views.MessageUnreadAPIView.as_view(), name='message-unread'),
    path('batch', views.MessageBatchAPIView.as_view(), name='message-batch'),
    path('send', views.MessageSendAPIView.as_view(), name='message-send'),
    path('recipients', views.MessageRecipientsAPIView.as_view(), name='message-recipients'),
    path('templates', views.MessageTemplateListAPIView.as_view(), name='message-template-list'),
    path('templates/preview', views.MessageTemplatePreviewAPIView.as_view(), name='message-template-preview'),
    path('templates/test-email', views.MessageTemplateTestEmailAPIView.as_view(), name='message-template-test-email'),
    path('templates/<str:template_key>', views.MessageTemplateDetailAPIView.as_view(), name='message-template-detail'),
    path('', views.MessageListAPIView.as_view(), name='message-list'),
    path('<int:message_id>', views.MessageDetailAPIView.as_view(), name='message-detail'),
]
