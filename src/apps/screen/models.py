"""
screen app 无自有业务模型。

大屏配置数据存储在 Redis 缓存中（通过 screenUtil 管理），不依赖数据库模型。
Django 要求每个已注册 app 必须存在 models.py，即使为空文件。
"""

