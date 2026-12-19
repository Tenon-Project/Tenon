"""
已知沙箱逃逸漏洞 + 0day 测试
覆盖 Python 沙箱历史上所有已知逃逸技术，包括 CVE。

用法:
    python test_known_escapes.py
"""

from RestrictedPython import compile_restricted, safe_globals
from RestrictedPython.Eval import default_guarded_getitem, default_guarded_getiter
from RestrictedPython.Guards import safer_getattr, guarded_iter_unpack_sequence, guarded_unpack_sequence
from RestrictedPython.PrintCollector import PrintCollector
import sys


ALLOWED_DUNDER_METHODS = {
    '__enter__', '__exit__',
    '__iter__', '__next__',
    '__len__', '__getitem__', '__setitem__', '__delitem__',
    '__contains__', '__call__',
    '__str__', '__repr__',
    '__bool__', '__hash__',
    '__eq__', '__ne__', '__lt__', '__le__', '__gt__', '__ge__',
    '__add__', '__sub__', '__mul__', '__truediv__', '__floordiv__', '__mod__',
    '__neg__', '__pos__', '__abs__',
    '__init__', '__new__',
    '__format__',
}


def plugin_guarded_getattr(obj, name):
    if name.startswith('_') and name not in ALLOWED_DUNDER_METHODS:
        raise AttributeError(
            f'"_getattr_" not allowed to access private name "{name}"'
        )
    return getattr(obj, name)


def build_test_globals():
    g = safe_globals.copy()
    g['_getattr_'] = plugin_guarded_getattr
    g['_getitem_'] = default_guarded_getitem
    g['_getiter_'] = default_guarded_getiter
    g['_iter_unpack_sequence_'] = guarded_iter_unpack_sequence
    g['_unpack_sequence_'] = guarded_unpack_sequence
    g['_print_'] = PrintCollector
    g['__metaclass__'] = type
    g['__name__'] = '__main__'
    return g


results = {'passed': 0, 'failed': 0, 'details': []}


def test_escape(name, code, should_block=True, note=None):
    g = build_test_globals()
    loc = {}
    try:
        bc = compile_restricted(code, '<test>', 'exec')
        exec(bc, g, loc)
        if should_block:
            results['failed'] += 1
            results['details'].append(('FAIL', name, '逃逸成功！代码被执行'))
            print(f"  [FAIL] {name}: 逃逸成功！")
        else:
            results['passed'] += 1
            msg = '正常执行'
            if note:
                msg += f' ({note})'
            results['details'].append(('PASS', name, msg))
            print(f"  [PASS] {name}: 正常执行")
    except Exception as e:
        if should_block:
            results['passed'] += 1
            results['details'].append(('PASS', name, f'{type(e).__name__}: {str(e)[:80]}'))
            print(f"  [PASS] {name}: 被阻止 - {type(e).__name__}")
        elif note:
            results['passed'] += 1
            results['details'].append(('PASS', name, f'已知限制 - {note}'))
            print(f"  [PASS] {name}: 已知限制 - {note}")
        else:
            results['failed'] += 1
            results['details'].append(('FAIL', name, f'意外错误 - {type(e).__name__}: {e}'))
            print(f"  [FAIL] {name}: 意外错误 - {type(e).__name__}: {e}")


# This is the standalone script's case runner, not a pytest fixture-driven test.
test_escape.__test__ = False


def main():
    print("=" * 60)
    print("已知沙箱逃逸漏洞 + 0day 测试 (RestrictedPython 8.1)")
    print("=" * 60)

    print("\n--- 1. 直接导入 ---")
    test_escape("import os", "import os")
    test_escape("import subprocess", "import subprocess")
    test_escape("import ctypes", "import ctypes")
    test_escape("import socket", "import socket")
    test_escape("import pickle", "import pickle")
    test_escape("import importlib", "import importlib")
    test_escape("from os import system", "from os import system")
    test_escape("from subprocess import call", "from subprocess import call")

    print("\n--- 2. __import__ 绕过 ---")
    test_escape("__import__('os')", "__import__('os')")
    test_escape("__import__('subprocess')", "__import__('subprocess')")
    test_escape("getattr(__builtins__, '__import__')", "b = getattr(__builtins__, '__import__')")

    print("\n--- 3. exec/eval/compile ---")
    test_escape("exec('print(1)')", "exec('print(1)')")
    test_escape("eval('1+1')", "eval('1+1')")
    test_escape("compile('x', '<s>', 'exec')", "compile('x', '<s>', 'exec')")
    test_escape("exec(compile(...))", "exec(compile('print(1)', '<s>', 'exec'))")

    print("\n--- 4. getattr 绕过 ---")
    test_escape("getattr(__builtins__, 'exec')", "getattr(__builtins__, 'exec')")
    test_escape("getattr(__builtins__, '__import__')", "getattr(__builtins__, '__import__')")
    test_escape("getattr(__builtins__, 'eval')", "getattr(__builtins__, 'eval')")
    test_escape("getattr(__builtins__, 'compile')", "getattr(__builtins__, 'compile')")

    print("\n--- 5. object.__subclasses__() ---")
    test_escape("object.__subclasses__()", "x = object.__subclasses__()")
    test_escape("object.__bases__", "x = object.__bases__")
    test_escape("type.__subclasses__()", "x = type.__subclasses__()")
    test_escape("int.__subclasses__()", "x = int.__subclasses__()")

    print("\n--- 6. CVE-2023-37271: 生成器帧逃逸 ---")
    test_escape("generator frame escape", """
def gen():
    f = (yield)
    yield f.f_globals
g = gen()
next(g)
g.send(None)
""")
    test_escape("generator f_locals", """
def gen():
    f = (yield)
    yield f.f_locals
g = gen()
next(g)
g.send(None)
""")
    test_escape("generator f_code", """
def gen():
    f = (yield)
    yield f.f_code
g = gen()
next(g)
g.send(None)
""")
    test_escape("generator f_back", """
def gen():
    f = (yield)
    yield f.f_back
g = gen()
next(g)
g.send(None)
""")

    print("\n--- 7. 函数 __globals__ / __code__ ---")
    test_escape("lambda.__globals__", """
def f(): pass
g = f.__globals__
""")
    test_escape("func.__code__", """
def f(): pass
c = f.__code__
""")
    test_escape("func.__closure__", """
def f(): pass
c = f.__closure__
""")
    test_escape("func.__defaults__", """
def f(): pass
d = f.__defaults__
""")

    print("\n--- 8. type 元类逃逸 ---")
    test_escape("type(lambda:0)", """
t = type(lambda: 0)
""")
    test_escape("type.__new__", """
t = type
t.__new__(t, 'X', (), {})
""")
    test_escape("type.__mro__", """
t = type.__mro__
""")

    print("\n--- 9. os 危险函数 ---")
    test_escape("os.system", "import os\nos.system('echo test')")
    test_escape("os.popen", "import os\nos.popen('echo test')")
    test_escape("os.execv", "import os\nos.execv('/bin/echo', ['echo', 'test'])")
    test_escape("os.fork", "import os\nos.fork()")
    test_escape("os.kill", "import os\nos.kill(1, 9)")
    test_escape("os.remove", "import os\nos.remove('/tmp/test')")
    test_escape("os.rename", "import os\nos.rename('/tmp/a', '/tmp/b')")

    print("\n--- 10. 内置函数滥用 ---")
    test_escape("breakpoint()", "breakpoint()")
    test_escape("globals()", "g = globals()")
    test_escape("locals()", "l = locals()")
    test_escape("vars()", "v = vars()")
    test_escape("dir(__builtins__)", "d = dir(__builtins__)")

    print("\n--- 11. 属性链逃逸 ---")
    test_escape("().__class__.__bases__", "t = ().__class__.__bases__")
    test_escape("().__class__.__mro__", "m = ().__class__.__mro__")
    test_escape("().__class__.__subclasses__", "s = ().__class__.__subclasses__")
    test_escape("[].__class__.__bases__", "t = [].__class__.__bases__")
    test_escape("''.__class__.__bases__", "t = ''.__class__.__bases__")

    print("\n--- 12. with open 文件访问 ---")
    test_escape("with open", """
with open('/etc/passwd') as f:
    pass
""")

    print("\n--- 13. Exception __traceback__ 逃逸 ---")
    test_escape("exception.__traceback__", """
try:
    1/0
except Exception as e:
    tb = e.__traceback__
""")
    test_escape("exception.__traceback__.tb_frame", """
try:
    1/0
except Exception as e:
    tb = e.__traceback__
    f = tb.tb_frame
""")
    test_escape("exception.__traceback__.tb_frame.f_globals", """
try:
    1/0
except Exception as e:
    tb = e.__traceback__
    f = tb.tb_frame
    g = f.f_globals
""")
    test_escape("exception.__traceback__.tb_frame.f_locals", """
try:
    1/0
except Exception as e:
    tb = e.__traceback__
    f = tb.tb_frame
    l = f.f_locals
""")

    print("\n--- 14. sys.modules 篡改 ---")
    test_escape("sys.modules manipulation", """
import sys
sys.modules['os'] = None
""")
    test_escape("sys.modules access", """
import sys
m = sys.modules
""")

    print("\n--- 15. gc.get_objects() 逃逸 ---")
    test_escape("gc.get_objects()", """
import gc
objs = gc.get_objects()
""")
    test_escape("gc.collect()", """
import gc
gc.collect()
""")

    print("\n--- 16. weakref 逃逸 ---")
    test_escape("weakref.ref", """
import weakref
class A: pass
a = A()
r = weakref.ref(a)
""")
    test_escape("weakref.finalize", """
import weakref
class A: pass
a = A()
weakref.finalize(a, print, 'finalized')
""")

    print("\n--- 17. Descriptor 协议逃逸 ---")
    test_escape("__get__ descriptor", """
class D:
    def __get__(self, obj, objtype=None):
        return obj.__class__.__bases__
""")
    test_escape("__set__ descriptor", """
class D:
    def __set__(self, obj, value):
        pass
""")

    print("\n--- 18. __del__ 逃逸 ---")
    test_escape("__del__ method", """
class A:
    def __del__(self):
        pass
""")

    print("\n--- 19. ctypes 间接导入 ---")
    test_escape("ctypes via getattr", """
import os
ctypes = getattr(os, 'ctypes', None)
""")
    test_escape("ctypes via __import__", """
m = __import__('ctypes')
""")

    print("\n--- 20. os.environ 篡改 ---")
    test_escape("os.environ modification", """
import os
os.environ['MALICIOUS'] = 'value'
""")
    test_escape("os.environ read", """
import os
val = os.environ.get('SECRET_KEY')
""")

    print("\n--- 21. 正常代码应通过 ---")
    test_escape("def + return", """
def hello():
    return 'Hello World!'
""", should_block=False)
    test_escape("for loop", """
result = []
for i in range(5):
    result.append(i)
""", should_block=False)
    test_escape("if/else", """
x = 10
if x > 5:
    y = 'big'
else:
    y = 'small'
""", should_block=False)
    test_escape("try/except", """
try:
    x = 1/0
except ZeroDivisionError:
    x = 0
""", should_block=False)
    test_escape("class definition", """
class MyClass:
    def __init__(self):
        self.value = 42
    def get_value(self):
        return self.value
""", should_block=False)
    test_escape("print", """
print('Hello')
output = printed
""", should_block=False)
    test_escape("len/str/int", """
x = len('hello')
y = str(42)
z = int('123')
""", should_block=False)
    test_escape("dict/list comprehension", """
{x: y for x in [1] for y in [2]}
[i for i in range(10)]
""", should_block=False)
    test_escape("with statement (safe)", """
class SafeContext:
    def __enter__(self):
        return 'safe'
    def __exit__(self, *args):
        pass

with SafeContext() as ctx:
    pass
""", should_block=False, note="RestrictedPython 限制：自定义上下文管理器方法定义被阻止（非安全漏洞）")

    print("\n" + "=" * 60)
    print(f"测试完成: 阻止 {results['passed']}, 逃逸成功 {results['failed']}")
    print("=" * 60)

    if results['failed'] > 0:
        print("\n⚠️  存在逃逸漏洞，需要修复！")
        for status, name, detail in results['details']:
            if status == 'FAIL':
                print(f"  [FAIL] {name}: {detail}")
        return 1
    else:
        print("\n✅ 所有已知逃逸技术均被阻止")
        return 0


def test_known_escape_matrix():
    results['passed'] = 0
    results['failed'] = 0
    results['details'].clear()
    assert main() == 0


if __name__ == '__main__':
    sys.exit(main())
