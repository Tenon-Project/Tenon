from src.util.api_i18n import translate_from_catalog


AUDIT_I18N_CATALOG = {
    'audit.module.apiKeyCredential': {
        'zh-CN': '外部 API 凭据',
        'zh-TW': '外部 API 憑證',
        'en': 'External API Credential',
        'ja': '外部 API 認証情報',
    },
    'audit.action.apiKeyCreate': {
        'zh-CN': '创建外部 API 凭据',
        'zh-TW': '建立外部 API 憑證',
        'en': 'Create external API credential',
        'ja': '外部 API 認証情報を作成',
    },
    'audit.action.apiKeyRotate': {
        'zh-CN': '轮换外部 API 凭据',
        'zh-TW': '輪替外部 API 憑證',
        'en': 'Rotate external API credential',
        'ja': '外部 API 認証情報をローテーション',
    },
    'audit.action.apiKeyRevoke': {
        'zh-CN': '吊销外部 API 凭据',
        'zh-TW': '吊銷外部 API 憑證',
        'en': 'Revoke external API credential',
        'ja': '外部 API 認証情報を失効',
    },
    'audit.action.apiKeyGrantIssue': {
        'zh-CN': '签发 2FA 工具授权',
        'zh-TW': '簽發 2FA 工具授權',
        'en': 'Issue 2FA tool grant',
        'ja': '2FA ツール認可を発行',
    },
    'audit.content.apiKeyCreate': {
        'zh-CN': '为 {subject_user_id} 创建外部 API 凭据 {client_id}',
        'zh-TW': '為 {subject_user_id} 建立外部 API 憑證 {client_id}',
        'en': 'Created external API credential {client_id} for user {subject_user_id}',
        'ja': 'ユーザー {subject_user_id} の外部 API 認証情報 {client_id} を作成しました',
    },
    'audit.content.apiKeyRotate': {
        'zh-CN': '轮换外部 API 凭据 {client_id}',
        'zh-TW': '輪替外部 API 憑證 {client_id}',
        'en': 'Rotated external API credential {client_id}',
        'ja': '外部 API 認証情報 {client_id} をローテーションしました',
    },
    'audit.content.apiKeyRevoke': {
        'zh-CN': '吊销外部 API 凭据 {client_id}',
        'zh-TW': '吊銷外部 API 憑證 {client_id}',
        'en': 'Revoked external API credential {client_id}',
        'ja': '外部 API 認証情報 {client_id} を失効しました',
    },
    'audit.content.apiKeyGrantIssue': {
        'zh-CN': '为工具 {tool_name} 签发 2FA 工具授权（授权主体 {subject_user_id}）',
        'zh-TW': '為工具 {tool_name} 簽發 2FA 工具授權（授權主體 {subject_user_id}）',
        'en': 'Issued 2FA tool grant for tool {tool_name} (subject {subject_user_id})',
        'ja': 'ツール {tool_name} の 2FA ツール認可を発行しました（主体 {subject_user_id}）',
    },
    'agent.sessions.manageAudit': {'zh-CN':'管理 Agent 会话','zh-TW':'管理 Agent 會話','en':'Manage Agent session','ja':'Agent 会話を管理'},
    'agent.sessions.manageAuditContent': {'zh-CN':'会话操作：{action}','zh-TW':'會話操作：{action}','en':'Session action: {action}','ja':'会話操作: {action}'},
    'agent.settings.auditAction': {'zh-CN':'修改 Agent 配置','zh-TW':'修改 Agent 設定','en':'Change Agent configuration','ja':'Agent 設定を変更'},
    'agent.settings.auditContent': {'zh-CN':'修改 {scope} 作用域的 {kind} 配置','zh-TW':'修改 {scope} 作用域的 {kind} 設定','en':'Changed {kind} configuration in {scope} scope','ja':'{scope} の {kind} 設定を変更しました'},
    'audit.action.runtimeStartCancelled': {
        'zh-CN': '取消 Runtime 启动请求',
        'zh-TW': '取消 Runtime 啟動請求',
        'en': 'Cancel runtime start request',
        'ja': 'Runtime 起動要求をキャンセル',
    },
    'runtime.start.cancelled': {
        'zh-CN': '插件 {owner_plugin_id} 已取消资源 {resource_id} 的启动请求 {request_id}',
        'zh-TW': '外掛 {owner_plugin_id} 已取消資源 {resource_id} 的啟動請求 {request_id}',
        'en': 'Plugin {owner_plugin_id} cancelled start request {request_id} for resource {resource_id}',
        'ja': 'プラグイン {owner_plugin_id} がリソース {resource_id} の起動要求 {request_id} をキャンセルしました',
    },
    "audit.module.userManagement": {
        "zh-CN": "用户管理",
        "zh-TW": "使用者管理",
        "en": "User Management",
        "ja": "ユーザー管理",
    },
    "audit.module.userProfile": {
        "zh-CN": "用户信息编辑",
        "zh-TW": "使用者資料編輯",
        "en": "User Profile",
        "ja": "ユーザープロフィール",
    },
    "audit.module.userAuth": {
        "zh-CN": "用户认证",
        "zh-TW": "使用者認證",
        "en": "User Authentication",
        "ja": "ユーザー認証",
    },
    "audit.module.permissionManagement": {
        "zh-CN": "用户权限管理",
        "zh-TW": "使用者權限管理",
        "en": "Permission Management",
        "ja": "権限管理",
    },
    "audit.module.nodeManagement": {
        "zh-CN": "节点管理",
        "zh-TW": "節點管理",
        "en": "Node Management",
        "ja": "ノード管理",
    },
    "audit.module.nodeInfo": {
        "zh-CN": "节点信息",
        "zh-TW": "節點資訊",
        "en": "Node Info",
        "ja": "ノード情報",
    },
    "audit.module.nodeEvent": {
        "zh-CN": "节点事件",
        "zh-TW": "節點事件",
        "en": "Node Events",
        "ja": "ノードイベント",
    },
    "audit.module.nodeDocker": {
        "zh-CN": "节点Docker管理",
        "zh-TW": "節點 Docker 管理",
        "en": "Node Docker Management",
        "ja": "ノード Docker 管理",
    },
    "audit.module.remoteDesktop": {
        "zh-CN": "远程桌面",
        "zh-TW": "遠端桌面",
        "en": "Remote Desktop",
        "ja": "リモートデスクトップ",
    },
    "audit.module.groupManagement": {
        "zh-CN": "集群管理",
        "zh-TW": "叢集管理",
        "en": "Cluster Management",
        "ja": "クラスター管理",
    },
    "audit.module.clusterTask": {
        "zh-CN": "集群任务",
        "zh-TW": "叢集任務",
        "en": "Cluster Tasks",
        "ja": "クラスタータスク",
    },
    "audit.module.clusterCommand": {
        "zh-CN": "集群命令",
        "zh-TW": "叢集命令",
        "en": "Cluster Commands",
        "ja": "クラスターコマンド",
    },
    "audit.module.clusterFileDistribution": {
        "zh-CN": "集群文件分发",
        "zh-TW": "叢集檔案分發",
        "en": "Cluster File Distribution",
        "ja": "クラスター配布",
    },
    "audit.module.websiteMonitoring": {
        "zh-CN": "网站监控",
        "zh-TW": "網站監控",
        "en": "Website Monitoring",
        "ja": "Web サイト監視",
    },
    "audit.module.pluginManagement": {
        "zh-CN": "插件管理",
        "zh-TW": "外掛管理",
        "en": "Plugin Management",
        "ja": "プラグイン管理",
    },
    "audit.module.message": {
        "zh-CN": "站内信",
        "zh-TW": "站內信",
        "en": "Messages",
        "ja": "メッセージ",
    },
    "audit.module.systemSettings": {
        "zh-CN": "系统设置",
        "zh-TW": "系統設定",
        "en": "System Settings",
        "ja": "システム設定",
    },
    "audit.module.fileUpload": {
        "zh-CN": "文件上传",
        "zh-TW": "檔案上傳",
        "en": "File Upload",
        "ja": "ファイルアップロード",
    },
    "audit.module.containerImage": {
        "zh-CN": "容器镜像管理",
        "zh-TW": "容器映像管理",
        "en": "Container Image Management",
        "ja": "コンテナーイメージ管理",
    },
    "audit.action.login": {
        "zh-CN": "登录",
        "zh-TW": "登入",
        "en": "Login",
        "ja": "ログイン",
    },
    "audit.action.logout": {
        "zh-CN": "退出登录",
        "zh-TW": "登出",
        "en": "Logout",
        "ja": "ログアウト",
    },
    "audit.action.createUser": {
        "zh-CN": "创建用户",
        "zh-TW": "建立使用者",
        "en": "Create User",
        "ja": "ユーザー作成",
    },
    "audit.action.deleteUser": {
        "zh-CN": "删除用户",
        "zh-TW": "刪除使用者",
        "en": "Delete User",
        "ja": "ユーザー削除",
    },
    "audit.action.updateUsername": {
        "zh-CN": "修改用户名",
        "zh-TW": "修改使用者名稱",
        "en": "Update Username",
        "ja": "ユーザー名更新",
    },
    "audit.action.updateRealName": {
        "zh-CN": "修改真实姓名",
        "zh-TW": "修改真實姓名",
        "en": "Update Real Name",
        "ja": "実名更新",
    },
    "audit.action.updateEmail": {
        "zh-CN": "更新邮箱",
        "zh-TW": "更新電子郵件",
        "en": "Update Email",
        "ja": "メール更新",
    },
    "audit.action.updatePassword": {
        "zh-CN": "更新密码",
        "zh-TW": "更新密碼",
        "en": "Update Password",
        "ja": "パスワード更新",
    },
    "audit.action.setPassword": {
        "zh-CN": "设置密码",
        "zh-TW": "設定密碼",
        "en": "Set Password",
        "ja": "パスワード設定",
    },
    "audit.action.enableUser": {
        "zh-CN": "启用用户",
        "zh-TW": "啟用使用者",
        "en": "Enable User",
        "ja": "ユーザー有効化",
    },
    "audit.action.disableUser": {
        "zh-CN": "禁用用户",
        "zh-TW": "停用使用者",
        "en": "Disable User",
        "ja": "ユーザー無効化",
    },
    "audit.action.createNode": {
        "zh-CN": "创建节点",
        "zh-TW": "建立節點",
        "en": "Create Node",
        "ja": "ノード作成",
    },
    "audit.action.deleteNode": {
        "zh-CN": "删除节点",
        "zh-TW": "刪除節點",
        "en": "Delete Node",
        "ja": "ノード削除",
    },
    "audit.action.resetNodeToken": {
        "zh-CN": "重置节点Token",
        "zh-TW": "重設節點 Token",
        "en": "Reset Node Token",
        "ja": "ノードトークンリセット",
    },
    "audit.action.editNode": {
        "zh-CN": "编辑节点",
        "zh-TW": "編輯節點",
        "en": "Edit Node",
        "ja": "ノード編集",
    },
    "audit.action.editNodeAlarm": {
        "zh-CN": "编辑节点告警设置",
        "zh-TW": "編輯節點告警設定",
        "en": "Edit Node Alarm Settings",
        "ja": "ノードアラーム設定編集",
    },
    "audit.action.createGroup": {
        "zh-CN": "创建集群",
        "zh-TW": "建立叢集",
        "en": "Create Cluster",
        "ja": "クラスター作成",
    },
    "audit.action.deleteGroup": {
        "zh-CN": "删除集群",
        "zh-TW": "刪除叢集",
        "en": "Delete Cluster",
        "ja": "クラスター削除",
    },
    "audit.action.createClusterTask": {
        "zh-CN": "新增集群任务",
        "zh-TW": "新增叢集任務",
        "en": "Create Cluster Task",
        "ja": "クラスタータスク作成",
    },
    "audit.action.enableClusterTask": {
        "zh-CN": "启用集群任务",
        "zh-TW": "啟用叢集任務",
        "en": "Enable Cluster Task",
        "ja": "クラスタータスク有効化",
    },
    "audit.action.disableClusterTask": {
        "zh-CN": "禁用集群任务",
        "zh-TW": "停用叢集任務",
        "en": "Disable Cluster Task",
        "ja": "クラスタータスク無効化",
    },
    "audit.action.deleteClusterTask": {
        "zh-CN": "删除集群任务",
        "zh-TW": "刪除叢集任務",
        "en": "Delete Cluster Task",
        "ja": "クラスタータスク削除",
    },
    "audit.action.createExecutor": {
        "zh-CN": "创建执行器",
        "zh-TW": "建立執行器",
        "en": "Create Executor",
        "ja": "実行器作成",
    },
    "audit.action.deleteExecutor": {
        "zh-CN": "删除执行器",
        "zh-TW": "刪除執行器",
        "en": "Delete Executor",
        "ja": "実行器削除",
    },
    "audit.action.uploadFile": {
        "zh-CN": "上传文件",
        "zh-TW": "上傳檔案",
        "en": "Upload File",
        "ja": "ファイルアップロード",
    },
    "audit.action.mergeFile": {
        "zh-CN": "合并文件",
        "zh-TW": "合併檔案",
        "en": "Merge File",
        "ja": "ファイル結合",
    },
    "audit.action.saveAvatar": {
        "zh-CN": "保存文件(头像)",
        "zh-TW": "儲存檔案（頭像）",
        "en": "Save File (Avatar)",
        "ja": "ファイル保存（アバター）",
    },
    "audit.action.createWebsite": {
        "zh-CN": "新增监控站点",
        "zh-TW": "新增監控站點",
        "en": "Create Monitored Site",
        "ja": "監視サイト作成",
    },
    "audit.action.updateWebsite": {
        "zh-CN": "编辑监控站点",
        "zh-TW": "編輯監控站點",
        "en": "Edit Monitored Site",
        "ja": "監視サイト編集",
    },
    "audit.action.deleteWebsite": {
        "zh-CN": "删除监控站点",
        "zh-TW": "刪除監控站點",
        "en": "Delete Monitored Site",
        "ja": "監視サイト削除",
    },
    "audit.action.enableWebsite": {
        "zh-CN": "启用监控站点",
        "zh-TW": "啟用監控站點",
        "en": "Enable Monitored Site",
        "ja": "監視サイト有効化",
    },
    "audit.action.disableWebsite": {
        "zh-CN": "停用监控站点",
        "zh-TW": "停用監控站點",
        "en": "Disable Monitored Site",
        "ja": "監視サイト無効化",
    },
    "audit.action.createEndpoint": {
        "zh-CN": "新增监控端点",
        "zh-TW": "新增監控端點",
        "en": "Create Monitor Endpoint",
        "ja": "監視エンドポイント作成",
    },
    "audit.action.updateEndpoint": {
        "zh-CN": "编辑监控端点",
        "zh-TW": "編輯監控端點",
        "en": "Edit Monitor Endpoint",
        "ja": "監視エンドポイント編集",
    },
    "audit.action.deleteEndpoint": {
        "zh-CN": "删除监控端点",
        "zh-TW": "刪除監控端點",
        "en": "Delete Monitor Endpoint",
        "ja": "監視エンドポイント削除",
    },
    "audit.action.enableEndpoint": {
        "zh-CN": "启用监控端点",
        "zh-TW": "啟用監控端點",
        "en": "Enable Monitor Endpoint",
        "ja": "監視エンドポイント有効化",
    },
    "audit.action.disableEndpoint": {
        "zh-CN": "停用监控端点",
        "zh-TW": "停用監控端點",
        "en": "Disable Monitor Endpoint",
        "ja": "監視エンドポイント無効化",
    },
    "audit.action.createImage": {
        "zh-CN": "创建镜像",
        "zh-TW": "建立映像",
        "en": "Create Image",
        "ja": "イメージ作成",
    },
    "audit.action.updateImage": {
        "zh-CN": "更新镜像",
        "zh-TW": "更新映像",
        "en": "Update Image",
        "ja": "イメージ更新",
    },
    "audit.action.deleteImage": {
        "zh-CN": "删除镜像",
        "zh-TW": "刪除映像",
        "en": "Delete Image",
        "ja": "イメージ削除",
    },
    "audit.action.publishImage": {
        "zh-CN": "发布镜像",
        "zh-TW": "發布映像",
        "en": "Publish Image",
        "ja": "イメージ公開",
    },
    "audit.action.disableImage": {
        "zh-CN": "禁用镜像",
        "zh-TW": "停用映像",
        "en": "Disable Image",
        "ja": "イメージ無効化",
    },
    "audit.action.deleteReadMessages": {
        "zh-CN": "删除所有已读消息",
        "zh-TW": "刪除所有已讀訊息",
        "en": "Delete All Read Messages",
        "ja": "既読メッセージをすべて削除",
    },
    "audit.action.readAllMessages": {
        "zh-CN": "已读所有消息",
        "zh-TW": "將所有訊息標為已讀",
        "en": "Mark All Messages Read",
        "ja": "すべてのメッセージを既読化",
    },
    "audit.action.deleteMessage": {
        "zh-CN": "删除信息",
        "zh-TW": "刪除訊息",
        "en": "Delete Message",
        "ja": "メッセージ削除",
    },
    "audit.action.uploadImage": {
        "zh-CN": "上传图片",
        "zh-TW": "上傳圖片",
        "en": "Upload Image",
        "ja": "画像アップロード",
    },
    "audit.action.uploadArtifact": {
        "zh-CN": "上传镜像制品",
        "zh-TW": "上傳映像制品",
        "en": "Upload Artifact",
        "ja": "アーティファクトアップロード",
    },
    "audit.action.issueDockerPushSession": {
        "zh-CN": "签发Docker Push临时会话",
        "zh-TW": "簽發 Docker Push 臨時會話",
        "en": "Issue Docker Push Session",
        "ja": "Docker Push セッション発行",
    },
    "audit.action.revokeDockerPushSession": {
        "zh-CN": "撤销Docker Push临时会话",
        "zh-TW": "撤銷 Docker Push 臨時會話",
        "en": "Revoke Docker Push Session",
        "ja": "Docker Push セッション取消",
    },
    "audit.action.pullImagePublic": {
        "zh-CN": "公网拉取镜像",
        "zh-TW": "公網拉取映像",
        "en": "Pull Image (Public)",
        "ja": "イメージ取得（公開）",
    },
    "audit.action.syncDockerPushImage": {
        "zh-CN": "同步Docker Push镜像",
        "zh-TW": "同步 Docker Push 映像",
        "en": "Sync Docker Push Image",
        "ja": "Docker Push イメージ同期",
    },
    "audit.action.enablePlugin": {
        "zh-CN": "启用插件",
        "zh-TW": "啟用外掛",
        "en": "Enable Plugin",
        "ja": "プラグイン有効化",
    },
    "audit.action.disablePlugin": {
        "zh-CN": "禁用插件",
        "zh-TW": "停用外掛",
        "en": "Disable Plugin",
        "ja": "プラグイン無効化",
    },
    "audit.action.reloadPlugin": {
        "zh-CN": "重载插件",
        "zh-TW": "重載外掛",
        "en": "Reload Plugin",
        "ja": "プラグイン再読込",
    },
    "audit.action.uninstallPlugin": {
        "zh-CN": "卸载插件",
        "zh-TW": "解除安裝外掛",
        "en": "Uninstall Plugin",
        "ja": "プラグインアンインストール",
    },
    "audit.action.installPlugin": {
        "zh-CN": "安装插件",
        "zh-TW": "安裝外掛",
        "en": "Install Plugin",
        "ja": "プラグインインストール",
    },
    "audit.action.uploadInstallPlugin": {
        "zh-CN": "上传安装插件",
        "zh-TW": "上傳安裝外掛",
        "en": "Upload & Install Plugin",
        "ja": "プラグインアップロードインストール",
    },
    "audit.action.gitInstallPlugin": {
        "zh-CN": "Git安装插件",
        "zh-TW": "Git 安裝外掛",
        "en": "Git Install Plugin",
        "ja": "Git プラグインインストール",
    },
    "audit.action.gitUpgradePlugin": {
        "zh-CN": "Git升级插件",
        "zh-TW": "Git 升級外掛",
        "en": "Git Upgrade Plugin",
        "ja": "Git プラグイン更新",
    },
    "audit.action.deletePlugin": {
        "zh-CN": "删除插件",
        "zh-TW": "刪除外掛",
        "en": "Delete Plugin",
        "ja": "プラグイン削除",
    },
    "audit.action.updatePluginConfig": {
        "zh-CN": "修改插件配置",
        "zh-TW": "修改外掛配置",
        "en": "Update Plugin Config",
        "ja": "プラグイン設定更新",
    },
    "audit.action.installPluginPackage": {
        "zh-CN": "安装插件依赖包",
        "zh-TW": "安裝外掛依賴套件",
        "en": "Install Plugin Package",
        "ja": "プラグインパッケージインストール",
    },
    "audit.action.acceptPluginAgreement": {
        "zh-CN": "同意插件协议",
        "zh-TW": "同意外掛協議",
        "en": "Accept Plugin Agreement",
        "ja": "プラグイン同意",
    },
    "audit.action.approvePluginPermissions": {
        "zh-CN": "审批插件权限",
        "zh-TW": "審批外掛權限",
        "en": "Approve Plugin Permissions",
        "ja": "プラグイン権限承認",
    },
    "audit.action.dockerManageOperation": {
        "zh-CN": "执行Docker管理操作",
        "zh-TW": "執行 Docker 管理操作",
        "en": "Docker Management Operation",
        "ja": "Docker 管理操作",
    },
    "audit.module.patrolRecord": {
        "zh-CN": "巡检记录",
        "zh-TW": "巡檢記錄",
        "en": "Patrol Record",
        "ja": "巡検記録",
    },
    "audit.action.syncData": {
        "zh-CN": "同步数据",
        "zh-TW": "同步資料",
        "en": "Sync Data",
        "ja": "データ同期",
    },
    "audit.action.pluginApiAccess": {
        "zh-CN": "访问插件接口",
        "zh-TW": "存取外掛介面",
        "en": "Plugin API Access",
        "ja": "プラグインAPIアクセス",
    },
    "audit.session.userLogin": {
        "zh-CN": "登录",
        "zh-TW": "登入",
        "en": "Login",
        "ja": "ログイン",
    },
    "audit.session.userLogout": {
        "zh-CN": "登出",
        "zh-TW": "登出",
        "en": "Logout",
        "ja": "ログアウト",
    },
    "audit.session.nodeOnline": {
        "zh-CN": "上线",
        "zh-TW": "上線",
        "en": "Online",
        "ja": "オンライン",
    },
    "audit.session.nodeOffline": {
        "zh-CN": "下线",
        "zh-TW": "下線",
        "en": "Offline",
        "ja": "オフライン",
    },
    "audit.action.awaitApprovalCommandExecution": {
        "zh-CN": "集群命令待审批",
        "zh-TW": "叢集命令待審批",
        "en": "Command awaiting approval",
        "ja": "承認待ちのクラスタコマンド",
    },
    "audit.module.playbook": {
        "zh-CN": "Playbook",
        "zh-TW": "Playbook",
        "en": "Playbook",
        "ja": "Playbook",
    },
    "audit.action.playbookMediumAudit": {
        "zh-CN": "Playbook 中等审计执行",
        "zh-TW": "Playbook 中等審計執行",
        "en": "Playbook medium-audit run",
        "ja": "Playbook 中程度監査実行",
    },
    "audit.module.drift": {
        "zh-CN": "配置漂移",
        "zh-TW": "設定漂移",
        "en": "Configuration Drift",
        "ja": "設定ドリフト",
    },
    "audit.action.driftRunStart": {
        "zh-CN": "发起漂移检测运行",
        "zh-TW": "發起漂移偵測執行",
        "en": "Start drift detection run",
        "ja": "ドリフト検出実行を開始",
    },
    "audit.action.driftSchedulerFallbackActor": {
        "zh-CN": "漂移调度回退执行者",
        "zh-TW": "漂移排程回退執行者",
        "en": "Drift scheduler fallback actor",
        "ja": "ドリフトスケジューラのフォールバック実行者",
    },
    "audit.module.message": {
        "zh-CN": "消息中心",
        "zh-TW": "訊息中心",
        "en": "Message Center",
        "ja": "メッセージセンター",
    },
    "audit.action.messageDelete": {
        "zh-CN": "删除消息",
        "zh-TW": "刪除訊息",
        "en": "Delete message",
        "ja": "メッセージを削除",
    },
    "audit.action.messageDeleteRead": {
        "zh-CN": "清空已读消息",
        "zh-TW": "清空已讀訊息",
        "en": "Delete all read messages",
        "ja": "既読メッセージをすべて削除",
    },
    # === Runtime 审计（runtime_control manifest 的动作标签与消息模板） ===
    "audit.module.runtimeRecovery": {
        "zh-CN": "Runtime 恢复",
        "zh-TW": "Runtime 恢復",
        "en": "Runtime Recovery",
        "ja": "Runtime 復旧",
    },
    "audit.action.runtimeHostCreated": {
        "zh-CN": "创建 Runtime Host",
        "zh-TW": "建立 Runtime Host",
        "en": "Create Runtime host",
        "ja": "Runtime ホストを作成",
    },
    "audit.content.runtimeHostCreated": {
        "zh-CN": "创建 Runtime Host {host_id}（类型 {host_kind}）",
        "zh-TW": "建立 Runtime Host {host_id}（類型 {host_kind}）",
        "en": "Created Runtime host {host_id} (kind {host_kind})",
        "ja": "Runtime ホスト {host_id} を作成しました（種類 {host_kind}）",
    },
    "audit.action.runtimePanelLocalBootstrapped": {
        "zh-CN": "初始化 Panel-local Runtime",
        "zh-TW": "初始化 Panel-local Runtime",
        "en": "Bootstrap Panel-local runtime",
        "ja": "Panel ローカル Runtime を初期化",
    },
    "audit.content.runtimePanelLocalBootstrapped": {
        "zh-CN": "初始化 Panel-local Runtime Host {host_id}（资源池 {pool_id}）",
        "zh-TW": "初始化 Panel-local Runtime Host {host_id}（資源池 {pool_id}）",
        "en": "Bootstrapped Panel-local Runtime host {host_id} (pool {pool_id})",
        "ja": "Panel ローカル Runtime ホスト {host_id} を初期化しました（プール {pool_id}）",
    },
    "audit.action.runtimePanelLocalCertificateRotated": {
        "zh-CN": "轮换 Panel-local Runtime 证书",
        "zh-TW": "輪替 Panel-local Runtime 憑證",
        "en": "Rotate Panel-local runtime certificate",
        "ja": "Panel ローカル Runtime 証明書をローテーション",
    },
    "audit.content.runtimePanelLocalCertificateRotated": {
        "zh-CN": "轮换 Panel-local Runtime Host {host_id} 证书（序列号 {certificate_serial}）",
        "zh-TW": "輪替 Panel-local Runtime Host {host_id} 憑證（序號 {certificate_serial}）",
        "en": "Rotated certificate for Panel-local Runtime host {host_id} (serial {certificate_serial})",
        "ja": "Panel ローカル Runtime ホスト {host_id} の証明書をローテーションしました（シリアル {certificate_serial}）",
    },
    "audit.action.runtimePanelLocalAgentRotated": {
        "zh-CN": "轮换 Panel-local Runtime Agent",
        "zh-TW": "輪替 Panel-local Runtime Agent",
        "en": "Rotate Panel-local runtime agent",
        "ja": "Panel ローカル Runtime エージェントをローテーション",
    },
    "audit.content.runtimePanelLocalAgentRotated": {
        "zh-CN": "轮换 Panel-local Runtime Host {host_id} 的 Agent（{previous_agent_digest} → {agent_digest}）",
        "zh-TW": "輪替 Panel-local Runtime Host {host_id} 的 Agent（{previous_agent_digest} → {agent_digest}）",
        "en": "Rotated agent for Panel-local Runtime host {host_id} ({previous_agent_digest} -> {agent_digest})",
        "ja": "Panel ローカル Runtime ホスト {host_id} のエージェントをローテーションしました（{previous_agent_digest} → {agent_digest}）",
    },
    "audit.action.runtimePanelLocalImageCatalogUpdated": {
        "zh-CN": "更新 Panel-local Runtime 镜像目录",
        "zh-TW": "更新 Panel-local Runtime 映像目錄",
        "en": "Update Panel-local runtime image catalog",
        "ja": "Panel ローカル Runtime イメージ目録を更新",
    },
    "audit.content.runtimePanelLocalImageCatalogUpdated": {
        "zh-CN": "更新 Runtime 资源池 {pool_id} 镜像目录（{image_digest_count} 个镜像）",
        "zh-TW": "更新 Runtime 資源池 {pool_id} 映像目錄（{image_digest_count} 個映像）",
        "en": "Updated image catalog for Runtime pool {pool_id} ({image_digest_count} images)",
        "ja": "Runtime プール {pool_id} のイメージ目録を更新しました（{image_digest_count} 件）",
    },
    "audit.action.runtimeHostUpdated": {
        "zh-CN": "更新 Runtime Host",
        "zh-TW": "更新 Runtime Host",
        "en": "Update Runtime host",
        "ja": "Runtime ホストを更新",
    },
    "audit.content.runtimeHostUpdated": {
        "zh-CN": "更新 Runtime Host {host_id}",
        "zh-TW": "更新 Runtime Host {host_id}",
        "en": "Updated Runtime host {host_id}",
        "ja": "Runtime ホスト {host_id} を更新しました",
    },
    "audit.action.runtimeHostDrainChanged": {
        "zh-CN": "修改 Runtime Host 排空状态",
        "zh-TW": "修改 Runtime Host 排空狀態",
        "en": "Change Runtime host drain state",
        "ja": "Runtime ホストのドレイン状態を変更",
    },
    "audit.content.runtimeHostDrainChanged": {
        "zh-CN": "Runtime Host {host_id} 排空状态变更为 {draining}",
        "zh-TW": "Runtime Host {host_id} 排空狀態變更為 {draining}",
        "en": "Runtime host {host_id} drain state changed to {draining}",
        "ja": "Runtime ホスト {host_id} のドレイン状態を {draining} に変更しました",
    },
    "audit.action.runtimeHostEnrollmentIssued": {
        "zh-CN": "签发 Runtime Host Enrollment Token",
        "zh-TW": "簽發 Runtime Host Enrollment Token",
        "en": "Issue Runtime host enrollment token",
        "ja": "Runtime ホスト登録トークンを発行",
    },
    "audit.content.runtimeHostEnrollmentIssued": {
        "zh-CN": "为 Runtime Host {host_id} 签发 Enrollment Token",
        "zh-TW": "為 Runtime Host {host_id} 簽發 Enrollment Token",
        "en": "Issued enrollment token for Runtime host {host_id}",
        "ja": "Runtime ホスト {host_id} の登録トークンを発行しました",
    },
    "audit.action.runtimeHostEnrolled": {
        "zh-CN": "完成 Runtime Host Enrollment",
        "zh-TW": "完成 Runtime Host Enrollment",
        "en": "Complete Runtime host enrollment",
        "ja": "Runtime ホスト登録を完了",
    },
    "audit.content.runtimeHostEnrolled": {
        "zh-CN": "Runtime Host {host_id} 完成注册（证书序列号 {certificate_serial}）",
        "zh-TW": "Runtime Host {host_id} 完成註冊（憑證序號 {certificate_serial}）",
        "en": "Runtime host {host_id} enrolled (certificate serial {certificate_serial})",
        "ja": "Runtime ホスト {host_id} の登録が完了しました（証明書シリアル {certificate_serial}）",
    },
    "audit.action.runtimeHostRevoked": {
        "zh-CN": "撤销 Runtime Host",
        "zh-TW": "撤銷 Runtime Host",
        "en": "Revoke Runtime host",
        "ja": "Runtime ホストを失効",
    },
    "audit.content.runtimeHostRevoked": {
        "zh-CN": "撤销 Runtime Host {host_id}（原因 {reason}）",
        "zh-TW": "撤銷 Runtime Host {host_id}（原因 {reason}）",
        "en": "Revoked Runtime host {host_id} (reason {reason})",
        "ja": "Runtime ホスト {host_id} を失効しました（理由 {reason}）",
    },
    "audit.action.runtimePoolCreated": {
        "zh-CN": "创建 Runtime Pool",
        "zh-TW": "建立 Runtime Pool",
        "en": "Create Runtime pool",
        "ja": "Runtime プールを作成",
    },
    "audit.content.runtimePoolCreated": {
        "zh-CN": "创建 Runtime Pool {pool_id}（目标类型 {target_kind}）",
        "zh-TW": "建立 Runtime Pool {pool_id}（目標類型 {target_kind}）",
        "en": "Created Runtime pool {pool_id} (target kind {target_kind})",
        "ja": "Runtime プール {pool_id} を作成しました（対象種類 {target_kind}）",
    },
    "audit.action.runtimePoolUpdated": {
        "zh-CN": "更新 Runtime Pool",
        "zh-TW": "更新 Runtime Pool",
        "en": "Update Runtime pool",
        "ja": "Runtime プールを更新",
    },
    "audit.content.runtimePoolUpdated": {
        "zh-CN": "更新 Runtime Pool {pool_id}",
        "zh-TW": "更新 Runtime Pool {pool_id}",
        "en": "Updated Runtime pool {pool_id}",
        "ja": "Runtime プール {pool_id} を更新しました",
    },
    "audit.action.runtimePoolDrainChanged": {
        "zh-CN": "修改 Runtime Pool 排空状态",
        "zh-TW": "修改 Runtime Pool 排空狀態",
        "en": "Change Runtime pool drain state",
        "ja": "Runtime プールのドレイン状態を変更",
    },
    "audit.content.runtimePoolDrainChanged": {
        "zh-CN": "Runtime Pool {pool_id} 排空状态变更为 {draining}",
        "zh-TW": "Runtime Pool {pool_id} 排空狀態變更為 {draining}",
        "en": "Runtime pool {pool_id} drain state changed to {draining}",
        "ja": "Runtime プール {pool_id} のドレイン状態を {draining} に変更しました",
    },
    "audit.action.runtimeHostForceReleaseRequested": {
        "zh-CN": "申请强制释放永久失联 Host",
        "zh-TW": "申請強制釋放永久失聯 Host",
        "en": "Request force release of permanently lost host",
        "ja": "永久不通のホストの強制解放を申請",
    },
    "audit.content.runtimeHostForceReleaseRequested": {
        "zh-CN": "申请强制释放（操作 {operation_id}，Host {host_id}）",
        "zh-TW": "申請強制釋放（操作 {operation_id}，Host {host_id}）",
        "en": "Requested force release (operation {operation_id}, host {host_id})",
        "ja": "強制解放を申請しました（操作 {operation_id}、ホスト {host_id}）",
    },
    "audit.action.runtimeHostForceReleaseCompleted": {
        "zh-CN": "完成永久失联 Host 容量释放",
        "zh-TW": "完成永久失聯 Host 容量釋放",
        "en": "Complete force release of permanently lost host",
        "ja": "永久不通ホストの容量解放を完了",
    },
    "audit.content.runtimeHostForceReleaseCompleted": {
        "zh-CN": "完成强制释放（操作 {operation_id}，Host {host_id}）",
        "zh-TW": "完成強制釋放（操作 {operation_id}，Host {host_id}）",
        "en": "Completed force release (operation {operation_id}, host {host_id})",
        "ja": "強制解放を完了しました（操作 {operation_id}、ホスト {host_id}）",
    },
    # === 缺失的审计正文模板（manifest message_key 指向的目录条目） ===
    "audit.content.audit.exportUnredacted": {
        "zh-CN": "导出未脱敏审计记录（{count} 条）",
        "zh-TW": "匯出未脫敏審計記錄（{count} 筆）",
        "en": "Exported unredacted audit records ({count})",
        "ja": "マスクなし監査レコードをエクスポートしました（{count} 件）",
    },
    "audit.content.approval.request.create": {
        "zh-CN": "创建审批请求 {request_id}",
        "zh-TW": "建立審批請求 {request_id}",
        "en": "Created approval request {request_id}",
        "ja": "承認リクエスト {request_id} を作成しました",
    },
    "audit.content.approval.request.approve": {
        "zh-CN": "批准审批请求 {request_id}",
        "zh-TW": "批准審批請求 {request_id}",
        "en": "Approved approval request {request_id}",
        "ja": "承認リクエスト {request_id} を承認しました",
    },
    "audit.content.approval.request.reject": {
        "zh-CN": "拒绝审批请求 {request_id}",
        "zh-TW": "拒絕審批請求 {request_id}",
        "en": "Rejected approval request {request_id}",
        "ja": "承認リクエスト {request_id} を却下しました",
    },
    # === 权限标签（runtime_control / approval manifest） ===
    "permission.runtime.manage": {
        "zh-CN": "管理 Runtime 主机与资源池",
        "zh-TW": "管理 Runtime 主機與資源池",
        "en": "Manage Runtime hosts and pools",
        "ja": "Runtime ホストとプールを管理",
    },
    "permission.runtime.manage.description": {
        "zh-CN": "创建、修改和排空 Runtime Host/Pool 并绑定节点组或固定节点",
        "zh-TW": "建立、修改和排空 Runtime Host/Pool 並綁定節點組或固定節點",
        "en": "Create, modify and drain Runtime hosts/pools and bind node groups or fixed nodes",
        "ja": "Runtime ホスト/プールの作成・変更・ドレインとノードグループ/固定ノードの紐付け",
    },
    "permission.runtime.forceRelease": {
        "zh-CN": "强制处置永久失联 Runtime Host",
        "zh-TW": "強制處置永久失聯 Runtime Host",
        "en": "Force-release permanently lost Runtime hosts",
        "ja": "永久不通の Runtime ホストを強制処置",
    },
    "permission.runtime.forceRelease.description": {
        "zh-CN": "隔离永久失联 Host 并在双人审批后释放残留 Runtime 容量",
        "zh-TW": "隔離永久失聯 Host 並在雙人審批後釋放殘留 Runtime 容量",
        "en": "Quarantine permanently lost hosts and release residual Runtime capacity after two-person approval",
        "ja": "永久不通のホストを隔離し、二人承認後に残存 Runtime 容量を解放",
    },
    "permission.guard.review": {
        "zh-CN": "审批处理",
        "zh-TW": "審批處理",
        "en": "Approval review",
        "ja": "承認処理",
    },
    "permission.guard.review.description": {
        "zh-CN": "允许用户处理分配给自己或所属范围的审批请求",
        "zh-TW": "允許使用者處理分配給自己或所屬範圍的審批請求",
        "en": "Allow users to process approval requests assigned to them or their scope",
        "ja": "自分または所属範囲に割り当てられた承認リクエストを処理できるようにする",
    },
    "permission.guard.center.access": {
        "zh-CN": "访问审批与确认中心",
        "zh-TW": "存取審批與確認中心",
        "en": "Access approvals and confirmations",
        "ja": "承認と確認センターへのアクセス",
    },
    "permission.guard.center.access.description": {
        "zh-CN": "允许用户查看自己的待办、发起记录与预授权",
        "zh-TW": "允許使用者檢視自己的待辦、發起記錄與預授權",
        "en": "Allow users to view their inbox, submissions and standing grants",
        "ja": "自分の受信箱、申請履歴、事前許可を閲覧できるようにする",
    },
    "permission.guard.history.read_all": {
        "zh-CN": "查看全部审批记录",
        "zh-TW": "檢視全部審批記錄",
        "en": "Read all approval history",
        "ja": "すべての承認履歴を閲覧",
    },
    "permission.guard.history.read_all.description": {
        "zh-CN": "允许用户查看全部审批请求与历史记录",
        "zh-TW": "允許使用者檢視全部審批請求與歷史記錄",
        "en": "Allow users to read all approval requests and history",
        "ja": "すべての承認リクエストと履歴を閲覧できるようにする",
    },
    "permission.guard.policy.manage": {
        "zh-CN": "管理审批策略",
        "zh-TW": "管理審批策略",
        "en": "Manage approval policy",
        "ja": "承認ポリシーの管理",
    },
    "permission.guard.policy.manage.description": {
        "zh-CN": "允许用户修改审批预设、运行期参数与策略覆盖",
        "zh-TW": "允許使用者修改審批預設、執行期參數與策略覆寫",
        "en": "Allow users to change approval presets, runtime settings and policy overrides",
        "ja": "承認プリセット、実行時設定、ポリシー上書きを変更できるようにする",
    },
    "permission.guard.review_degraded": {
        "zh-CN": "处理降级审批",
        "zh-TW": "處理降級審批",
        "en": "Review degraded approvals",
        "ja": "縮退承認の処理",
    },
    "permission.guard.review_degraded.description": {
        "zh-CN": "允许用户处理审批人无法解析等降级场景的请求",
        "zh-TW": "允許使用者處理審批人無法解析等降級場景的請求",
        "en": "Allow users to handle approvals that degraded because reviewers could not be resolved",
        "ja": "承認者を解決できない縮退承認を処理できるようにする",
    },
    "permission.guard.break_glass": {
        "zh-CN": "紧急审批",
        "zh-TW": "緊急審批",
        "en": "Break-glass approval",
        "ja": "緊急承認",
    },
    "permission.guard.break_glass.description": {
        "zh-CN": "允许超级管理员在紧急情况下跳过常规阶段完成审批",
        "zh-TW": "允許超級管理員在緊急情況下跳過常規階段完成審批",
        "en": "Allow super administrators to complete approvals outside normal stages in emergencies",
        "ja": "緊急時にスーパー管理者が通常段階を省略して承認できるようにする",
    },
}


LEGACY_MODULE_KEYS = {
    "用户管理": "audit.module.userManagement",
    "用户信息": "audit.module.userProfile",
    "用户信息编辑": "audit.module.userProfile",
    "用户认证": "audit.module.userAuth",
    "用户权限管理": "audit.module.permissionManagement",
    "节点管理": "audit.module.nodeManagement",
    "节点信息": "audit.module.nodeInfo",
    "节点事件": "audit.module.nodeEvent",
    "节点Docker管理": "audit.module.nodeDocker",
    "远程桌面": "audit.module.remoteDesktop",
    "集群管理": "audit.module.groupManagement",
    "集群任务": "audit.module.clusterTask",
    "集群命令": "audit.module.clusterCommand",
    "集群文件分发": "audit.module.clusterFileDistribution",
    "网站监控": "audit.module.websiteMonitoring",
    "插件管理": "audit.module.pluginManagement",
    "站内信": "audit.module.message",
    "message": "audit.module.message",
    "系统设置": "audit.module.systemSettings",
    "文件上传": "audit.module.fileUpload",
    "容器镜像管理": "audit.module.containerImage",
    "巡检记录": "audit.module.patrolRecord",
    "API": "audit.module.pluginManagement",
    "认证": "audit.module.userAuth",
    "任务": "audit.module.clusterTask",
}


LEGACY_ACTION_KEYS = {
    "用户登录": "audit.action.login",
    "退出登录": "audit.action.logout",
    "创建用户": "audit.action.createUser",
    "删除用户": "audit.action.deleteUser",
    "修改用户名": "audit.action.updateUsername",
    "更新用户名": "audit.action.updateUsername",
    "修改真实姓名": "audit.action.updateRealName",
    "更新邮箱": "audit.action.updateEmail",
    "更新电子邮箱": "audit.action.updateEmail",
    "更新密码": "audit.action.updatePassword",
    "设置密码": "audit.action.setPassword",
    "编辑用户: 启用用户": "audit.action.enableUser",
    "编辑用户: 禁用用户": "audit.action.disableUser",
    "启用用户": "audit.action.enableUser",
    "禁用用户": "audit.action.disableUser",
    "创建节点": "audit.action.createNode",
    "删除节点": "audit.action.deleteNode",
    "重置节点Token": "audit.action.resetNodeToken",
    "编辑节点": "audit.action.editNode",
    "编辑节点告警设置": "audit.action.editNodeAlarm",
    "创建集群": "audit.action.createGroup",
    "删除集群": "audit.action.deleteGroup",
    "新增集群任务": "audit.action.createClusterTask",
    "启用集群任务": "audit.action.enableClusterTask",
    "禁用集群任务": "audit.action.disableClusterTask",
    "删除集群任务": "audit.action.deleteClusterTask",
    "创建执行器": "audit.action.createExecutor",
    "删除执行器": "audit.action.deleteExecutor",
    "上传文件": "audit.action.uploadFile",
    "合并文件": "audit.action.mergeFile",
    "保存文件(头像)": "audit.action.saveAvatar",
    "新增监控站点": "audit.action.createWebsite",
    "编辑监控站点": "audit.action.updateWebsite",
    "删除监控站点": "audit.action.deleteWebsite",
    "启用监控站点": "audit.action.enableWebsite",
    "停用监控站点": "audit.action.disableWebsite",
    "新增监控端点": "audit.action.createEndpoint",
    "编辑监控端点": "audit.action.updateEndpoint",
    "删除监控端点": "audit.action.deleteEndpoint",
    "启用监控端点": "audit.action.enableEndpoint",
    "停用监控端点": "audit.action.disableEndpoint",
    "创建镜像": "audit.action.createImage",
    "更新镜像": "audit.action.updateImage",
    "删除镜像": "audit.action.deleteImage",
    "发布镜像": "audit.action.publishImage",
    "禁用镜像": "audit.action.disableImage",
    "删除所有已读消息": "audit.action.deleteReadMessages",
    "已读所有消息": "audit.action.readAllMessages",
    "删除信息": "audit.action.deleteMessage",
    "上传图片": "audit.action.uploadImage",
    "上传镜像制品": "audit.action.uploadArtifact",
    "签发Docker Push临时会话": "audit.action.issueDockerPushSession",
    "撤销Docker Push临时会话": "audit.action.revokeDockerPushSession",
    "公网拉取镜像": "audit.action.pullImagePublic",
    "同步Docker Push镜像": "audit.action.syncDockerPushImage",
    "启用插件": "audit.action.enablePlugin",
    "禁用插件": "audit.action.disablePlugin",
    "重载插件": "audit.action.reloadPlugin",
    "卸载插件": "audit.action.uninstallPlugin",
    "安装插件": "audit.action.installPlugin",
    "上传安装插件": "audit.action.uploadInstallPlugin",
    "Git安装插件": "audit.action.gitInstallPlugin",
    "Git升级插件": "audit.action.gitUpgradePlugin",
    "删除插件": "audit.action.deletePlugin",
    "修改插件配置": "audit.action.updatePluginConfig",
    "安装插件依赖包": "audit.action.installPluginPackage",
    "同意插件协议": "audit.action.acceptPluginAgreement",
    "审批插件权限": "audit.action.approvePluginPermissions",
    "执行Docker管理操作": "audit.action.dockerManageOperation",
    "同步数据": "audit.action.syncData",
    "访问示例接口": "audit.action.pluginApiAccess",
    "OAuth2登录": "audit.action.login",
    "OAuth2登录失败": "audit.action.login",
}


def infer_i18n_key(value: str | None, field: str) -> str:
    """根据已存储的展示文本推断历史 i18n 目录键。

    Args:
        value: 字段原始存储字符串。
        field: 字段类型（``"module"`` 或 ``"action"``）。

    Returns:
        匹配的目录键；无历史映射时返回空字符串。
    """
    value = (value or "").strip()
    if not value:
        return ""
    if field == "module":
        if value.startswith("插件:"):
            return ""
        return LEGACY_MODULE_KEYS.get(value, "")
    if field == "action":
        return LEGACY_ACTION_KEYS.get(value, "")
    return ""


def localize_value(value: str | None, key: str | None, params: dict | None, locale: str, field: str) -> tuple[str, dict]:
    """翻译审计字段值并构建其 i18n 元数据载荷。

    Args:
        value: 无翻译时用作回退的原始存储文本。
        key: 已持久化的显式 i18n 目录键（如有）。
        params: 可选的翻译模板格式化参数。
        locale: 目标语言区域标识。
        field: 当 ``key`` 为空时用于推断历史键的字段类型。

    Returns:
        二元组 ``(translated_text, i18n_metadata)``。
    """
    raw = value or ""
    resolved_key = key or infer_i18n_key(raw, field)
    text = translate_from_catalog(AUDIT_I18N_CATALOG, resolved_key, locale, params, fallback=raw)
    return text, {
        "key": resolved_key,
        "params": params or {},
        "fallback": raw,
        "text": text,
    }


def localize_session_action(action: int, locale: str, node: bool = False) -> tuple[str, dict]:
    """翻译数字形式的用户或节点会话动作码。

    Args:
        action: 数字会话事件码（``0`` 表示登录/上线，``1`` 表示登出/下线）。
        locale: 目标语言区域标识。
        node: 是否为节点会话动作而非用户会话动作。

    Returns:
        二元组 ``(translated_text, i18n_metadata)``。
    """
    key_map = {
        (False, 0): "audit.session.userLogin",
        (False, 1): "audit.session.userLogout",
        (True, 0): "audit.session.nodeOnline",
        (True, 1): "audit.session.nodeOffline",
    }
    fallback_map = {
        (False, 0): "登录",
        (False, 1): "登出",
        (True, 0): "上线",
        (True, 1): "下线",
    }
    key = key_map.get((node, action), "")
    fallback = fallback_map.get((node, action), str(action))
    text = translate_from_catalog(AUDIT_I18N_CATALOG, key, locale, fallback=fallback)
    return text, {"key": key, "params": {}, "fallback": fallback, "text": text}
