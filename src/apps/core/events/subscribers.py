"""
业务 app 的域事件订阅注册占位模块。

业务 app 通过 DomainEventBus 注册各自的事件处理器。
本模块刻意保持为占位——订阅声明放在各 app 自己的模块中
（如 apps/group/events.py、apps/message/subscribers.py），以保持松耦合。
"""

