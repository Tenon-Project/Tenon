# 浏览器消息推送

消息中心提供每个用户、每个浏览器的自主订阅开关。默认关闭，只有用户点击「开启推送」并接受浏览器授权后才登记订阅；关闭页面不影响后台通知。用户可对当前浏览器开启或隐藏真实消息标题及正文摘要。新版开启推送前明确选择预览，既有旧版订阅保持通用提醒直至主动启用预览。预览仅加密发送给收件用户对应浏览器，可能显示在锁屏；正文去除HTML并限长，不使用通知内容提供的跳转地址。点击后进入站内消息中心。取消当前浏览器时先撤销服务端订阅，再注销浏览器端点；用户也可取消自己全部浏览器。退出登录撤销当前浏览器的订阅。

## 部署要求

- 页面需要可信 HTTPS（本机 localhost 开发入口例外），支持 Service Worker、Push API、Notifications API。部分浏览器／系统要求应用安装为桌面或主屏幕应用。
- web_develop/public/tenon-browser-push/sw.js 必须随静态资源发布，拥有独立 /tenon-browser-push/ 注册域；不拦截应用的网络请求。
- Django 安装级 SECRET_KEY 必须保持稳定；VAPID 独立域密钥由该持久密钥派生。密钥轮换后用户需要重新订阅。可按 RFC 8292 通过 TENON_WEB_PUSH_CONTACT 环境变量配置运营方的联系 URI（mailto: 或 https:），不使用用户邮箱。
- Worker 需消费 message-browser-push 队列，默认独立/嵌入式 Worker 配置已包含。启用自定义队列列表的部署需加入该队列。
- Worker 需要访问浏览器官方 Push Service（如 FCM、Mozilla Autopush、Apple Web Push、Windows 通知服务）的 HTTPS 出站网络。不跟随重定向，默认拒绝非公开地址，订阅端点凭据在主库按独立域加密。若运营方明确使用受信 TUN 代理的 198.18.0.0/15 fake-IP 模式，可配置 TENON_WEB_PUSH_TRUSTED_TUN_FAKE_IP=1，只允许该保留网段；仍拒绝其他私网地址并强制校验官方域名及 HTTPS 证书。
- 迁移 message.0011_browserpushsubscription 与 message.0012_browserpushsubscription_show_preview 通过正常数据库迁移应用。新功能不影响已有站内信、邮件、短信、插件渠道，无订阅时不排入推送任务。

## 投递性质

Web Push 由浏览器提供商中转，仍依赖浏览器与系统通知设置、提供商可用性。通知服务收到接受响应并不等于用户已看到通知。后台投递按消息与订阅 ID 幂等；403 等永久拒绝只记录状态码，404/410 自动删除过期订阅；网络故障交由任务重试。站内信始终保留为权威来源。
