"""节点信号定义：control_refresh 用于节点控制通道刷新通知。"""
from django.dispatch import Signal

control_refresh = Signal()
