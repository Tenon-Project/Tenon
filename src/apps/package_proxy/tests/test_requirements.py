"""T03 requirements 解析器验收：选项接管、拒绝项、嵌套与重写。

pip 中央代理任务单 T03：处理 -i/--index-url/--extra-index-url（等号与
空格两种写法）、续行、注释、哈希，保留版本约束/extras/markers；
VCS、file://、任意路径、--trusted-host 拒绝；嵌套 -r/-c 递归验证、
限深与检环。
"""

from __future__ import annotations

from django.test import TestCase

from src.apps.package_proxy.services.requirements import (
    RequirementsError,
    canonical_name,
    parse_requirements_text,
    rewrite_requirement_lines,
)


class CanonicalNameTests(TestCase):
    """PEP 503 规范名归一。"""

    def test_canonical_name(self) -> None:
        """点/下划线/连字符连续段归一为单个连字符并小写。"""
        self.assertEqual(canonical_name("Foo_Bar.baz"), "foo-bar-baz")
        self.assertEqual(canonical_name("flit_core"), "flit-core")
        self.assertEqual(canonical_name("A"), "a")


class OptionTakeoverTests(TestCase):
    """源配置选项被识别并接管，不透传 pip。"""

    def test_index_url_space_and_equals_forms(self) -> None:
        """-i / --index-url 的空格与等号写法均可识别。"""
        parsed = parse_requirements_text(
            "--index-url=https://mirror.example/simple\n"
            "-i https://other.example/simple\n"
            "--extra-index-url=https://extra.example/simple\n"
            "requests==2.31.0\n"
        )
        self.assertEqual(parsed.index_urls, ("https://mirror.example/simple", "https://other.example/simple"))
        self.assertEqual(parsed.extra_index_urls, ("https://extra.example/simple",))

    def test_continuation_and_comments(self) -> None:
        """反斜杠续行合并；行内注释剥离；空行忽略。"""
        parsed = parse_requirements_text(
            "# 顶部注释\n"
            "requests >= 2.28, \\\n"
            "  < 3.0  # 行内注释\n"
            "\n"
            "--index-url https://mirror.example/simple\n"
        )
        self.assertEqual(len(parsed.requirements), 1)
        entry = parsed.requirements[0]
        self.assertEqual(entry.canonical, "requests")
        self.assertTrue(entry.has_version_constraint)
        self.assertNotIn("#", entry.raw_tail)
        # pip 语义：逗号是合法约束分隔符，续行合并后保留
        self.assertIn(">= 2.28", entry.raw_tail)
        self.assertIn("< 3.0", entry.raw_tail)

    def test_find_links_local_and_remote_split(self) -> None:
        """本地目录与远程 URL 的 find-links 分开收集；路径穿越拒绝。"""
        parsed = parse_requirements_text(
            "--find-links ./wheels\n--find-links=https://fl.example/wheels\n"
        )
        self.assertEqual(parsed.find_links_dirs, ("./wheels",))
        self.assertEqual(parsed.find_links_urls, ("https://fl.example/wheels",))
        with self.assertRaises(RequirementsError):
            parse_requirements_text("--find-links /etc/passwd\n")
        with self.assertRaises(RequirementsError):
            parse_requirements_text("--find-links ../escape\n")

    def test_hashes_and_markers_preserved(self) -> None:
        """版本约束、--hash 与 markers 原样保留在 raw_tail。"""
        parsed = parse_requirements_text(
            "requests==2.31.0 --hash=sha256:abcdef0123456789\n"
            'uvicorn[standard]>=0.20; python_version >= "3.9"\n'
        )
        first, second = parsed.requirements
        self.assertIn("--hash=sha256:abcdef0123456789", first.raw_tail)
        self.assertEqual(second.extras, ("standard",))
        self.assertIn("python_version", second.raw_tail)


class RejectTests(TestCase):
    """永久拒绝项与结构非法。"""

    def test_trusted_host_rejected(self) -> None:
        """--trusted-host 一律拒绝。"""
        with self.assertRaises(RequirementsError):
            parse_requirements_text("--trusted-host mirror.example\nrequests\n")

    def test_vcs_rejected(self) -> None:
        """git+/svn+ 等 VCS 来源拒绝。"""
        with self.assertRaises(RequirementsError):
            parse_requirements_text("demo @ git+https://github.com/x/y.git\n")
        with self.assertRaises(RequirementsError):
            parse_requirements_text("svn+https://example/repo demo\n")

    def test_file_url_rejected(self) -> None:
        """file:// 与本地路径拒绝。"""
        with self.assertRaises(RequirementsError):
            parse_requirements_text("demo @ file:///tmp/pkg.whl\n")
        with self.assertRaises(RequirementsError):
            parse_requirements_text("/abs/path/pkg.whl\n")

    def test_http_and_credentialed_url_rejected(self) -> None:
        """来源必须 https 且不带凭证。"""
        with self.assertRaises(RequirementsError):
            parse_requirements_text("--index-url http://mirror.example/simple\n")
        with self.assertRaises(RequirementsError):
            parse_requirements_text("--index-url https://user:pass@mirror.example/simple\n")

    def test_unrecognized_line_rejected(self) -> None:
        """无法识别的依赖行显式报错，不静默忽略。"""
        with self.assertRaises(RequirementsError):
            parse_requirements_text("this is not a requirement line\n")

    def test_inline_source_in_requirement_rejected(self) -> None:
        """依赖行尾部内嵌源配置拒绝（绕过尝试，全变体）。"""
        for malicious in (
            "requests==1.0 --index-url https://evil.example",
            "requests==1.0 --trusted-host evil.example",
            "requests==1.0 --process-dependency-links",
            "requests==1.0 -r evil.txt",
            "requests==1.0 -c evil.txt",
        ):
            with self.assertRaises(RequirementsError, msg=malicious):
                parse_requirements_text(malicious + "\n")

    def test_comment_continuation_does_not_swallow_next_line(self) -> None:
        """以反斜杠结尾的注释行不吞掉下一行依赖（pip 语义）。"""
        parsed = parse_requirements_text(
            "# comment \\\nrequests==1.0\n"
        )
        self.assertEqual(len(parsed.requirements), 1)
        self.assertEqual(parsed.requirements[0].canonical, "requests")

    def test_absolute_and_relative_path_rejected(self) -> None:
        """裸路径行拒绝。"""
        with self.assertRaises(RequirementsError):
            parse_requirements_text("./local.whl\n")
        with self.assertRaises(RequirementsError):
            parse_requirements_text("../up.whl\n")


class NestedRequirementsTests(TestCase):
    """嵌套 -r/-c：递归展开、限深、检环。"""

    def test_nested_r_expanded(self) -> None:
        """-r 嵌套清单经 loader 递归合并。"""
        parsed = parse_requirements_text(
            "-r base.txt\nrequests\n",
            loader=lambda name: "--index-url https://mirror.example/simple\nflask\n" if name == "base.txt" else "",
        )
        self.assertEqual(parsed.index_urls, ("https://mirror.example/simple",))
        self.assertEqual({e.canonical for e in parsed.requirements}, {"flask", "requests"})

    def test_nested_cycle_rejected(self) -> None:
        """嵌套清单成环拒绝。"""
        with self.assertRaises(RequirementsError):
            parse_requirements_text(
                "-r a.txt\n",
                loader=lambda name: "-r b.txt\n" if name == "a.txt" else "-r a.txt\n",
            )

    def test_nested_depth_limit(self) -> None:
        """递归深度超限拒绝。"""
        def loader(name: str) -> str:
            """伪造 requirements 加载器：返回递增嵌套引用链，触发递归深度超限。"""
            return f"-r {int(name.split('.')[0]) + 1}.txt\n" if name.split(".")[0].isdigit() else "-r 1.txt\n"

        with self.assertRaises(RequirementsError):
            parse_requirements_text("-r 1.txt\n", loader=loader)

    def test_nested_without_loader_rejected(self) -> None:
        """未提供读取器时嵌套引用拒绝（不静默跳过）。"""
        with self.assertRaises(RequirementsError):
            parse_requirements_text("-r base.txt\nrequests\n")

    def test_constraint_file_recorded(self) -> None:
        """-c 约束文件记录并参与限深/检环。"""
        parsed = parse_requirements_text(
            "-c constraints.txt\nrequests\n",
            loader=lambda name: "flask==2.0\n" if name == "constraints.txt" else "",
        )
        self.assertEqual(parsed.constraint_files, ("constraints.txt",))
        with self.assertRaises(RequirementsError):
            parse_requirements_text(
                "-c a.txt\n",
                loader=lambda name: "-c a.txt\n",
            )


class RewriteTests(TestCase):
    """重写行：源配置剥离、语义保留、直链占位。"""

    def test_rewrite_strips_sources_keeps_semantics(self) -> None:
        """重写输出不含任何源配置；版本约束保留。"""
        parsed = parse_requirements_text(
            "--index-url https://mirror.example/simple\n"
            "requests==2.31.0\n"
            'uvicorn[standard]>=0.20; python_version >= "3.9"\n'
        )
        lines = rewrite_requirement_lines(parsed)
        joined = "\n".join(lines)
        self.assertNotIn("--index-url", joined)
        self.assertIn("requests==2.31.0", joined)
        self.assertIn("uvicorn[standard]>=0.20", joined)
        self.assertIn('python_version >= "3.9"', joined)

    def test_rewrite_direct_url_placeholder(self) -> None:
        """直接 URL 引用改写为受控引用占位。"""
        parsed = parse_requirements_text(
            "demo @ https://files.example/pkg/demo-1.0-py3-none-any.whl\n"
        )
        lines = rewrite_requirement_lines(parsed)
        self.assertEqual(lines, ("demo @ <controlled-ref:demo>",))
