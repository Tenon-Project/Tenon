"""aarch64 nginx 入口脚本的证书处理行为测试。

设计约束（务必保持）：卷里只要存在任何证书材料，脚本就**完全不写、不删、
不移动**。证书删除不可恢复，因此放弃一切自动判断与自动重签——此前尝试过
issuer==subject 判定、stamp 配置比对、证书指纹绑定，每一版都在某些真实组合
（运维自签、私有 CA 根、口令私钥、分批投放、fail-closed 回退）下误删了
运维材料。自动重签只是便利，不值得承担这个风险。

这些测试**实际执行**脚本并检查落盘结果，而不是匹配源码字符串。
"""
from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
ENTRYPOINT = ROOT / "deploy/lite/nginx-entrypoint.sh"
TEMPLATE = ROOT / "deploy/lite/default.conf.template"
LOCATIONS = ROOT / "deploy/lite/panel-locations.conf"


def _openssl(*args: str, cwd: Path) -> None:
    """在给定目录执行 openssl，失败直接让测试报错。"""

    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def _make_ca_signed_cert(directory: Path) -> None:
    """生成一张由测试 CA 签发的证书（issuer 与 subject 不同）。"""

    directory.mkdir(parents=True, exist_ok=True)
    _openssl(
        "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "30",
        "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Test Root CA",
        cwd=directory,
    )
    _openssl(
        "req", "-nodes", "-newkey", "rsa:2048",
        "-keyout", "privkey.pem", "-out", "leaf.csr",
        "-subj", "/CN=panel.example.com",
        "-addext", "subjectAltName=DNS:panel.example.com",
        cwd=directory,
    )
    _openssl(
        "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", "fullchain.pem", "-days", "30",
        cwd=directory,
    )


def _make_self_signed_cert(directory: Path, common_name: str) -> None:
    """生成一张自签证书（issuer 与 subject 相同）。"""

    directory.mkdir(parents=True, exist_ok=True)
    _openssl(
        "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "30",
        "-keyout", "privkey.pem", "-out", "fullchain.pem",
        "-subj", f"/CN={common_name}",
        "-addext", f"subjectAltName=DNS:{common_name}",
        cwd=directory,
    )


def _run_entrypoint(
    tls_directory: Path,
    *,
    hostname: str,
    ip: str = "127.0.0.1",
    self_signed: bool = True,
    hide_openssl: bool = False,
) -> subprocess.CompletedProcess[str]:
    """以真实 shell 执行入口脚本，把容器内路径重定向到测试目录。"""

    script = ENTRYPOINT.read_text(encoding="utf-8")
    patched = (
        script
        .replace(
            "tls_directory=/etc/nginx/tenon/tls",
            f"tls_directory={tls_directory}",
            1,
        )
        .replace(
            "template=/opt/tenon/default.conf.template",
            f"template={TEMPLATE}",
            1,
        )
        .replace(
            "target=/etc/nginx/conf.d/default.conf",
            f"target={tls_directory}/default.conf",
            1,
        )
        .replace(
            "fragment_directory=/etc/nginx/tenon/fragments",
            f"fragment_directory={tls_directory}/fragments",
            1,
        )
        .replace(
            "include /etc/nginx/tenon/panel-locations.conf;",
            f"include {LOCATIONS};",
        )
    )
    assert patched != script, "脚本结构已变，测试用的路径替换需要同步更新"

    runner = tls_directory.parent / "entrypoint-under-test.sh"
    runner.write_text(patched, encoding="utf-8")

    if hide_openssl:
        # 构造只含必要工具、不含 openssl 的 PATH，模拟 alpine 变体。
        bin_directory = tls_directory.parent / "nobin"
        bin_directory.mkdir(exist_ok=True)
        for tool in (
            "sh", "date", "cut", "sed", "awk", "grep", "cat",
            "mv", "rm", "mkdir", "chmod", "mktemp", "rmdir",
        ):
            located = subprocess.run(
                ["sh", "-c", f"command -v {tool}"], capture_output=True, text=True
            ).stdout.strip()
            if located:
                (bin_directory / tool).symlink_to(located)
        # true 通常是 shell 内建，command -v 不返回路径；显式链接 /bin/true。
        (bin_directory / "true").symlink_to("/usr/bin/true")
        path_value = str(bin_directory)
    else:
        path_value = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin"

    environment = {
        "PATH": path_value,
        "TLS_HOSTNAME": hostname,
        "TLS_IP": ip,
        "TLS_SELF_SIGNED": "true" if self_signed else "false",
    }
    return subprocess.run(
        ["/bin/sh", str(runner), "true"],
        env=environment,
        capture_output=True,
        text=True,
    )


def _digest(path: Path) -> str:
    """返回文件内容的稳定摘要，用于判断是否被改动。"""

    return hashlib.sha256(path.read_bytes()).hexdigest()


def _seed(tls: Path, source: Path, *names: str) -> None:
    """把指定材料拷进 TLS 目录。"""

    tls.mkdir(exist_ok=True)
    for name in names:
        (tls / name).write_bytes((source / name).read_bytes())


def _certificate_subject(path: Path) -> str:
    """读取证书 subject，用于确认证书内容。"""

    return subprocess.run(
        ["openssl", "x509", "-noout", "-subject", "-in", str(path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def test_ca_signed_certificate_is_never_modified(tmp_path: Path) -> None:
    """企业 CA 证书在任何配置下都不得被改动。"""

    tls = tmp_path / "tls"
    source = tmp_path / "source"
    _make_ca_signed_cert(source)
    _seed(tls, source, "fullchain.pem", "privkey.pem")
    before = _digest(tls / "fullchain.pem")

    result = _run_entrypoint(tls, hostname="different.example.com")

    assert result.returncode == 0, result.stderr
    assert _digest(tls / "fullchain.pem") == before
    assert (tls / "privkey.pem").is_file()
    assert "leaving it untouched" in result.stderr


def test_operator_self_signed_certificate_is_never_modified(tmp_path: Path) -> None:
    """运维自签证书同样不得改动（issuer==subject 不是修改理由）。"""

    tls = tmp_path / "tls"
    source = tmp_path / "source"
    _make_self_signed_cert(source, "internal.lan")
    _seed(tls, source, "fullchain.pem", "privkey.pem")
    before = _digest(tls / "fullchain.pem")

    result = _run_entrypoint(tls, hostname="internal.lan")

    assert result.returncode == 0, result.stderr
    assert _digest(tls / "fullchain.pem") == before


def test_config_change_never_touches_operator_certificate(tmp_path: Path) -> None:
    """改 hostname/IP 不会重签——换证书由运维自己替换文件。"""

    tls = tmp_path / "tls"
    source = tmp_path / "source"
    _make_ca_signed_cert(source)
    _seed(tls, source, "fullchain.pem", "privkey.pem")
    before = _digest(tls / "fullchain.pem")

    assert _run_entrypoint(tls, hostname="first.lan").returncode == 0
    assert _run_entrypoint(tls, hostname="second.lan", ip="192.168.1.99").returncode == 0

    assert _digest(tls / "fullchain.pem") == before, "配置变更导致证书被替换"


def test_legacy_stamp_file_has_no_effect(tmp_path: Path) -> None:
    """历史遗留的 stamp 文件不得再影响任何判断，也不被清除。"""

    tls = tmp_path / "tls"
    source = tmp_path / "source"
    _make_ca_signed_cert(source)
    _seed(tls, source, "fullchain.pem", "privkey.pem")
    stamp_content = "old-board.lan|10.0.0.9\n"
    (tls / "subject.stamp").write_text(stamp_content, encoding="utf-8")
    before = _digest(tls / "fullchain.pem")

    result = _run_entrypoint(tls, hostname="new-board.lan")

    assert result.returncode == 0, result.stderr
    assert _digest(tls / "fullchain.pem") == before
    assert (tls / "subject.stamp").read_text(encoding="utf-8") == stamp_content


def test_encrypted_private_key_is_preserved(tmp_path: Path) -> None:
    """口令保护的私钥是合法交付形式；脚本保留材料，不判定也不替换。"""

    tls = tmp_path / "tls"
    source = tmp_path / "source"
    _make_ca_signed_cert(source)
    _seed(tls, source, "fullchain.pem")
    subprocess.run(
        [
            "openssl", "pkey", "-in", str(source / "privkey.pem"),
            "-aes256", "-passout", "pass:secret",
            "-out", str(tls / "privkey.pem"),
        ],
        check=True,
        capture_output=True,
    )
    certificate_before = _digest(tls / "fullchain.pem")
    key_before = _digest(tls / "privkey.pem")

    result = _run_entrypoint(tls, hostname="panel.example.com")

    assert result.returncode == 0, result.stderr
    assert _digest(tls / "fullchain.pem") == certificate_before
    assert _digest(tls / "privkey.pem") == key_before


def test_missing_openssl_never_deletes_existing_certificate(tmp_path: Path) -> None:
    """镜像缺 openssl 时必须保留材料。"""

    tls = tmp_path / "tls"
    source = tmp_path / "source"
    _make_ca_signed_cert(source)
    _seed(tls, source, "fullchain.pem", "privkey.pem")
    before = _digest(tls / "fullchain.pem")

    result = _run_entrypoint(tls, hostname="panel.example.com", hide_openssl=True)

    assert result.returncode == 0, result.stderr
    assert (tls / "fullchain.pem").is_file(), "缺 openssl 导致证书被删除"
    assert _digest(tls / "fullchain.pem") == before
    assert (tls / "privkey.pem").is_file()


def test_half_material_is_left_untouched(tmp_path: Path) -> None:
    """只有半个材料时也不得覆盖、移走或凭空补齐。

    分批投放是现实场景（docker cp 单文件、拷贝中断）。若脚本补一个配不上的
    私钥，nginx 会因 key values mismatch 永久起不来，而日志却报告成功。
    """

    tls = tmp_path / "tls"
    source = tmp_path / "source"
    _make_ca_signed_cert(source)
    _seed(tls, source, "fullchain.pem")
    original = (tls / "fullchain.pem").read_bytes()

    result = _run_entrypoint(tls, hostname="fresh.lan")

    assert result.returncode == 0, result.stderr
    assert (tls / "fullchain.pem").read_bytes() == original, "半个材料被覆盖"
    assert not (tls / "privkey.pem").exists(), "不应凭空补一个配不上的私钥"
    assert not list(tls.glob("*.broken.*")), "不应把运维材料改名"
    assert "incomplete" in result.stderr


def test_corrupt_certificate_is_left_untouched(tmp_path: Path) -> None:
    """证书损坏时保留原文件并告警，由运维处理。"""

    tls = tmp_path / "tls"
    tls.mkdir()
    (tls / "fullchain.pem").write_text("not a certificate", encoding="utf-8")
    (tls / "privkey.pem").write_text("not a key", encoding="utf-8")

    result = _run_entrypoint(tls, hostname="fresh.lan")

    assert result.returncode == 0, result.stderr
    assert (tls / "fullchain.pem").read_text(encoding="utf-8") == "not a certificate"


def test_empty_volume_generates_paired_self_signed_certificate(tmp_path: Path) -> None:
    """空卷生成自签证书，且证书与私钥必须配对。"""

    tls = tmp_path / "tls"
    result = _run_entrypoint(tls, hostname="board.lan", ip="192.168.1.26")

    assert result.returncode == 0, result.stderr
    assert "board.lan" in _certificate_subject(tls / "fullchain.pem")

    certificate_public = subprocess.run(
        ["openssl", "x509", "-noout", "-pubkey", "-in", str(tls / "fullchain.pem")],
        capture_output=True, text=True, check=True,
    ).stdout
    key_public = subprocess.run(
        ["openssl", "pkey", "-pubout", "-in", str(tls / "privkey.pem")],
        capture_output=True, text=True, check=True,
    ).stdout
    assert certificate_public == key_public, "生成的证书与私钥不配对"


def test_generation_leaves_no_partial_files(tmp_path: Path) -> None:
    """生成过程不得在卷里留下暂存目录或临时文件。"""

    tls = tmp_path / "tls"
    assert _run_entrypoint(tls, hostname="board.lan").returncode == 0

    leftovers = [path.name for path in tls.iterdir() if path.name.startswith(".staging")]
    assert not leftovers, f"残留暂存目录: {leftovers}"
    assert not list(tls.glob("*.tmp")), "残留临时文件"


def test_generated_certificate_is_reused_on_next_start(tmp_path: Path) -> None:
    """二次启动复用已有证书（材料存在即不动）。"""

    tls = tmp_path / "tls"
    assert _run_entrypoint(tls, hostname="stable.lan").returncode == 0
    first = _digest(tls / "fullchain.pem")

    assert _run_entrypoint(tls, hostname="stable.lan").returncode == 0
    assert _digest(tls / "fullchain.pem") == first


def test_self_signed_disabled_without_certificate_fails_closed(tmp_path: Path) -> None:
    """空卷且禁止自签时明确失败，不生成弱证书。"""

    tls = tmp_path / "tls"
    result = _run_entrypoint(tls, hostname="ok.lan", self_signed=False)

    assert result.returncode != 0
    assert not (tls / "fullchain.pem").exists()


def test_invalid_ip_is_rejected_before_writing_anything(tmp_path: Path) -> None:
    """非法 TLS_IP 会进入 SAN，必须在写任何文件前拒绝。"""

    tls = tmp_path / "tls"

    for bad_ip in ("999.999.999.999", "010.1.1.1", "1.2.3.4,DNS:evil.example", "1.2.3"):
        result = _run_entrypoint(tls, hostname="ok.lan", ip=bad_ip)
        assert result.returncode != 0, f"{bad_ip} 未被拒绝"
        assert not (tls / "fullchain.pem").exists(), f"{bad_ip} 仍然签发了证书"


def test_invalid_hostname_is_rejected(tmp_path: Path) -> None:
    """hostname 会进入 -subj/-addext，必须拒绝注入字符。"""

    tls = tmp_path / "tls"

    for bad_host in (
        "a|b", "a b", "a_b", "-lead", "trail-", "a..b",
        "*.wild", "a,DNS:evil.example",
    ):
        result = _run_entrypoint(tls, hostname=bad_host)
        assert result.returncode != 0, f"{bad_host} 未被拒绝"
        assert not (tls / "fullchain.pem").exists()

def test_failed_generation_leaves_no_top_level_material(tmp_path: Path) -> None:
    """生成中途失败时，卷顶层不得留下半套材料。

    openssl 被中断（SIGKILL / ENOSPC）时会只写出其中一个文件；因为在暂存
    目录里生成，顶层应为空，否则下次启动会因「有材料」而拒绝生成，导致
    面板永久起不来。
    """

    tls = tmp_path / "tls"

    # 用一个只会写私钥、随后失败的 openssl 桩替换真实 openssl。
    bin_directory = tmp_path / "bin"
    bin_directory.mkdir()
    stub = bin_directory / "openssl"
    stub.write_text(
        "#!/bin/sh\n"
        "case \"$1\" in\n"
        "  req)\n"
        "    while [ $# -gt 0 ]; do\n"
        "      if [ \"$1\" = \"-keyout\" ]; then shift; printf 'partial' > \"$1\"; fi\n"
        "      shift\n"
        "    done\n"
        "    exit 1\n"
        "    ;;\n"
        "esac\n"
        "exit 1\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    for tool in ("sh", "mktemp", "rmdir", "rm", "true"):
        located = subprocess.run(
            ["sh", "-c", f"command -v {tool}"], capture_output=True, text=True
        ).stdout.strip()
        if located and located != tool:
            (bin_directory / tool).symlink_to(located)
    (bin_directory / "true").symlink_to("/usr/bin/true")

    script = ENTRYPOINT.read_text(encoding="utf-8")
    patched = (
        script
        .replace("tls_directory=/etc/nginx/tenon/tls", f"tls_directory={tls}", 1)
        .replace("template=/opt/tenon/default.conf.template", f"template={TEMPLATE}", 1)
        .replace("target=/etc/nginx/conf.d/default.conf", f"target={tls}/default.conf", 1)
        .replace(
            "fragment_directory=/etc/nginx/tenon/fragments",
            f"fragment_directory={tls}/fragments",
            1,
        )
        .replace(
            "include /etc/nginx/tenon/panel-locations.conf;",
            f"include {LOCATIONS};",
        )
    )
    runner = tmp_path / "entrypoint-under-test.sh"
    runner.write_text(patched, encoding="utf-8")

    subprocess.run(
        ["/bin/sh", str(runner), "true"],
        env={
            "PATH": str(bin_directory),
            "TLS_HOSTNAME": "board.lan",
            "TLS_IP": "127.0.0.1",
            "TLS_SELF_SIGNED": "true",
        },
        capture_output=True,
        text=True,
    )

    assert not (tls / "fullchain.pem").exists(), "失败后顶层残留了证书"
    assert not (tls / "privkey.pem").exists(), "失败后顶层残留了私钥"


def test_garbage_openssl_output_is_rejected(tmp_path: Path) -> None:
    """openssl 输出不可解析时应判定失败，而不是留下垃圾证书。"""

    tls = tmp_path / "tls"
    bin_directory = tmp_path / "bin"
    bin_directory.mkdir()
    stub = bin_directory / "openssl"
    # req 成功但写出垃圾；x509 校验必然失败。
    stub.write_text(
        "#!/bin/sh\n"
        "case \"$1\" in\n"
        "  req)\n"
        "    while [ $# -gt 0 ]; do\n"
        "      case \"$1\" in\n"
        "        -keyout) shift; printf 'garbage' > \"$1\" ;;\n"
        "        -out) shift; printf 'garbage' > \"$1\" ;;\n"
        "      esac\n"
        "      shift\n"
        "    done\n"
        "    exit 0\n"
        "    ;;\n"
        "esac\n"
        "exit 1\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    for tool in ("sh", "mktemp", "rmdir", "rm", "true"):
        located = subprocess.run(
            ["sh", "-c", f"command -v {tool}"], capture_output=True, text=True
        ).stdout.strip()
        if located and located != tool:
            (bin_directory / tool).symlink_to(located)
    (bin_directory / "true").symlink_to("/usr/bin/true")

    script = ENTRYPOINT.read_text(encoding="utf-8")
    patched = (
        script
        .replace("tls_directory=/etc/nginx/tenon/tls", f"tls_directory={tls}", 1)
        .replace("template=/opt/tenon/default.conf.template", f"template={TEMPLATE}", 1)
        .replace("target=/etc/nginx/conf.d/default.conf", f"target={tls}/default.conf", 1)
        .replace(
            "fragment_directory=/etc/nginx/tenon/fragments",
            f"fragment_directory={tls}/fragments",
            1,
        )
        .replace(
            "include /etc/nginx/tenon/panel-locations.conf;",
            f"include {LOCATIONS};",
        )
    )
    runner = tmp_path / "entrypoint-under-test.sh"
    runner.write_text(patched, encoding="utf-8")

    result = subprocess.run(
        ["/bin/sh", str(runner), "true"],
        env={
            "PATH": str(bin_directory),
            "TLS_HOSTNAME": "board.lan",
            "TLS_IP": "127.0.0.1",
            "TLS_SELF_SIGNED": "true",
        },
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert not (tls / "fullchain.pem").exists(), "垃圾输出被当成有效证书落盘"


def test_missing_openssl_on_empty_volume_explains_the_problem(tmp_path: Path) -> None:
    """空卷 + 缺 openssl 时，错误信息必须指向镜像而不是笼统失败。"""

    tls = tmp_path / "tls"
    result = _run_entrypoint(tls, hostname="board.lan", hide_openssl=True)

    assert result.returncode != 0
    assert "openssl is absent" in result.stderr
