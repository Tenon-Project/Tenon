"""插件宿主测试包的共享夹具。"""


def perm_decl(permission, purpose=None, effect=None, required=True):
    """构造供 manifest 契约测试使用的完整权限声明。"""
    return {
        'permission': permission,
        'required': required,
        'purpose': purpose or {
            'zh-CN': f'测试用途: {permission}',
            'en': f'Test purpose: {permission}',
        },
        'effect': effect or {
            'zh-CN': f'测试影响: {permission}',
            'en': f'Test effect: {permission}',
        },
    }
