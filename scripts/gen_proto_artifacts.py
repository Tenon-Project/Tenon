#!/usr/bin/env python3
"""从编译后的 ``FileDescriptorSet`` 生成策略表并修正 Python 生成桩的包路径。"""
from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory


SECURITY_EXTENSION_FULL_NAME = "tenon.options.v1.security"
SECURITY_RULE_MESSAGE_NAME = "tenon.options.v1.RpcSecurityRule"
SECURITY_FIELD_NUMBER = 51001


@dataclass(frozen=True)
class ExtractedMethodPolicy:
    """为单个 RPC 方法提取的安全与流式策略元数据。"""
    full_method: str
    service_full_name: str
    method_name: str
    proto_file: str
    client_streaming: bool
    server_streaming: bool
    has_security: bool
    critical: bool
    permission_code: str
    safe_flag: str
    default_timeout_ms: int
    audit_category: str


def _decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    """从 ``buf`` 的 ``pos`` 偏移处解码无符号 protobuf base-128 varint。

    Args:
        buf: 原始序列化 protobuf 字节缓冲区。
        pos: 起始字节偏移量。

    Returns:
        二元组 ``(decoded_value, next_pos)``。
    """
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _extract_extension_bytes(serialized_options: bytes, target_field: int) -> bytes | None:
    """从 ``MethodOptions`` 二进制中提取指定扩展字段的 length-delimited 载荷。

    Args:
        serialized_options: 方法选项消息的序列化 protobuf 字节串。
        target_field: 待提取的数字扩展字段编号。

    Returns:
        匹配到的原始 length-delimited 载荷字节串，未找到时返回 ``None``。

    Raises:
        ValueError: 遇到不支持的 protobuf wire type 时抛出。
    """
    pos = 0
    n = len(serialized_options)
    while pos < n:
        tag, pos = _decode_varint(serialized_options, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            _, pos = _decode_varint(serialized_options, pos)
        elif wire_type == 1:
            pos += 8
        elif wire_type == 2:
            length, pos = _decode_varint(serialized_options, pos)
            chunk = serialized_options[pos : pos + length]
            pos += length
            if field_num == target_field:
                return chunk
        elif wire_type == 5:
            pos += 4
        else:
            raise ValueError(f"Unsupported protobuf wire_type={wire_type} in MethodOptions")
    return None


def _compile_descriptor_bytes(proto_root: Path) -> bytes:
    """在临时目录中按需用 ``protoc`` 编译 ``FileDescriptorSet`` 字节串。

    Args:
        proto_root: 包含 ``tenon/`` proto 目录树的根目录。

    Returns:
        编译得到的原始 ``FileDescriptorSet`` 字节串。

    Raises:
        FileNotFoundError: ``proto_root/tenon`` 下未找到任何 ``.proto`` 文件时抛出。
        RuntimeError: ``protoc`` 以非零退出码结束时抛出。
    """
    import shutil
    import subprocess
    import sys
    import tempfile

    proto_files = sorted(str(p) for p in (proto_root / "tenon").rglob("*.proto"))
    if not proto_files:
        raise FileNotFoundError(f"no .proto files found under {proto_root / 'tenon'}")

    with tempfile.TemporaryDirectory(prefix="tenon_proto_desc_") as tmp_dir:
        out_file = Path(tmp_dir) / "descriptor.pb"
        protoc_bin = shutil.which("protoc")
        if protoc_bin:
            cmd = [protoc_bin]
        else:
            cmd = [sys.executable, "-m", "grpc_tools.protoc"]
        cmd.extend([
            "-I", str(proto_root),
            "--include_imports",
            "--include_source_info",
            f"--descriptor_set_out={out_file}",
            *proto_files,
        ])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"failed to compile proto descriptor: {proc.stderr.strip() or proc.stdout.strip()}")
        return out_file.read_bytes()


def extract_method_policies(descriptor_path: Path) -> list[ExtractedMethodPolicy]:
    """解析 ``descriptor.pb``（缺失时按需编译 proto）并提取全部 RPC 方法策略。

    Args:
        descriptor_path: 编译后的 ``FileDescriptorSet`` 文件路径。

    Returns:
        覆盖 ``tenon.*`` 包的已排序 ``ExtractedMethodPolicy`` 列表。
    """
    if descriptor_path.exists():
        raw = descriptor_path.read_bytes()
    else:
        proto_root = Path(__file__).resolve().parents[1] / "proto"
        raw = _compile_descriptor_bytes(proto_root)
    fds = descriptor_pb2.FileDescriptorSet()
    fds.ParseFromString(raw)

    pool = descriptor_pool.DescriptorPool()
    for file_proto in fds.file:
        pool.AddSerializedFile(file_proto.SerializeToString())

    rule_desc = pool.FindMessageTypeByName(SECURITY_RULE_MESSAGE_NAME)
    rule_cls = message_factory.GetMessageClass(rule_desc)

    policies: list[ExtractedMethodPolicy] = []
    for file_proto in fds.file:
        if not file_proto.package.startswith("tenon."):
            continue
        for svc in file_proto.service:
            svc_full = f"{file_proto.package}.{svc.name}"
            for method in svc.method:
                full_method = f"/{svc_full}/{method.name}"
                has_security = False
                critical = False
                permission_code = ""
                safe_flag = ""
                default_timeout_ms = 0
                audit_category = ""

                if method.HasField("options"):
                    raw_opts = method.options.SerializeToString()
                    ext_bytes = _extract_extension_bytes(raw_opts, SECURITY_FIELD_NUMBER)
                    if ext_bytes is not None:
                        has_security = True
                        rule_msg = rule_cls()
                        rule_msg.ParseFromString(ext_bytes)
                        critical = bool(rule_msg.critical)
                        permission_code = str(rule_msg.permission_code)
                        safe_flag = str(rule_msg.safe_flag)
                        default_timeout_ms = int(rule_msg.default_timeout_ms)
                        audit_category = str(rule_msg.audit_category)

                policies.append(
                    ExtractedMethodPolicy(
                        full_method=full_method,
                        service_full_name=svc_full,
                        method_name=method.name,
                        proto_file=file_proto.name,
                        client_streaming=bool(method.client_streaming),
                        server_streaming=bool(method.server_streaming),
                        has_security=has_security,
                        critical=critical,
                        permission_code=permission_code,
                        safe_flag=safe_flag,
                        default_timeout_ms=default_timeout_ms,
                        audit_category=audit_category,
                    )
                )
    policies.sort(key=lambda item: item.full_method)
    return policies


def render_go_method_policy(policies: Iterable[ExtractedMethodPolicy]) -> str:
    """生成 Go 网关使用的冻结策略表 ``gateway/internal/contract/method_policy.gen.go``。

    Args:
        policies: 已提取的 RPC 方法策略集合。

    Returns:
        生成的 Go 源码文本。
    """
    items = list(policies)
    lines = [
        "// Code generated by scripts/gen_proto_artifacts.py. DO NOT EDIT.",
        "",
        "package contract",
        "",
        "// MethodPolicy 描述单个 gRPC 方法的安全策略与超时配置，直接提取自 proto 方法扩展选项。",
        "type MethodPolicy struct {",
        "\tFullMethod       string",
        "\tService          string",
        "\tMethod           string",
        "\tCritical         bool",
        "\tPermissionCode   string",
        "\tSafeFlag         string",
        "\tDefaultTimeoutMs uint32",
        "\tAuditCategory    string",
        "\tClientStreaming  bool",
        "\tServerStreaming  bool",
        "}",
        "",
        "// MethodPolicies 为只读全量方法策略索引，供网关鉴权、流控与审计拦截器查表使用。",
        "var MethodPolicies = map[string]MethodPolicy{",
    ]
    for p in items:
        lines.extend([
            f'\t{p.full_method!r}: {{'.replace("'", '"'),
            f'\t\tFullMethod:       "{p.full_method}",',
            f'\t\tService:          "{p.service_full_name}",',
            f'\t\tMethod:           "{p.method_name}",',
            f'\t\tCritical:         {"true" if p.critical else "false"},',
            f'\t\tPermissionCode:   "{p.permission_code}",',
            f'\t\tSafeFlag:         "{p.safe_flag}",',
            f'\t\tDefaultTimeoutMs: {p.default_timeout_ms},',
            f'\t\tAuditCategory:    "{p.audit_category}",',
            f'\t\tClientStreaming:  {"true" if p.client_streaming else "false"},',
            f'\t\tServerStreaming:  {"true" if p.server_streaming else "false"},',
            "\t},",
        ])
    lines.extend([
        "}",
        "",
        "// LookupMethodPolicy 按 gRPC FullMethod 精确查找安全策略。",
        "func LookupMethodPolicy(fullMethod string) (MethodPolicy, bool) {",
        "\tswitch fullMethod {",
    ])
    for p in items:
        lines.extend([
            f'\tcase "{p.full_method}":',
            f'\t\treturn MethodPolicies["{p.full_method}"], true',
        ])
    lines.extend([
        "\tdefault:",
        "\t\treturn MethodPolicy{}, false",
        "\t}",
        "}",
        "",
    ])
    return "\n".join(lines)


def render_python_method_policy(policies: Iterable[ExtractedMethodPolicy]) -> str:
    """生成 Python 侧冻结的 ``MappingProxyType`` 方法策略模块。

    Args:
        policies: 已提取的 RPC 方法策略集合。

    Returns:
        生成的 Python 源码文本。
    """
    items = list(policies)
    lines = [
        "# Code generated by scripts/gen_proto_artifacts.py. DO NOT EDIT.",
        "from __future__ import annotations",
        "",
        "from dataclasses import dataclass",
        "from types import MappingProxyType",
        "",
        "",
        "@dataclass(frozen=True)",
        "class RpcMethodPolicy:",
        '    """从 proto ``(tenon.options.v1.security)`` 提取的冻结方法安全策略。"""',
        "",
        "    full_method: str",
        "    service: str",
        "    method: str",
        "    critical: bool",
        "    permission_code: str",
        "    safe_flag: str",
        "    default_timeout_ms: int",
        "    audit_category: str",
        "    client_streaming: bool",
        "    server_streaming: bool",
        "",
        "",
        "METHOD_POLICIES: MappingProxyType[str, RpcMethodPolicy] = MappingProxyType({",
    ]
    for p in items:
        lines.extend([
            f'    "{p.full_method}": RpcMethodPolicy(',
            f'        full_method="{p.full_method}",',
            f'        service="{p.service_full_name}",',
            f'        method="{p.method_name}",',
            f'        critical={p.critical!r},',
            f'        permission_code="{p.permission_code}",',
            f'        safe_flag="{p.safe_flag}",',
            f'        default_timeout_ms={p.default_timeout_ms},',
            f'        audit_category="{p.audit_category}",',
            f'        client_streaming={p.client_streaming!r},',
            f'        server_streaming={p.server_streaming!r},',
            "    ),",
        ])
    lines.extend([
        "})",
        "",
        "",
        "def get_method_policy(full_method: str) -> RpcMethodPolicy | None:",
        '    """按完整 gRPC 方法路径返回冻结的安全策略。',
        "",
        "    Args:",
        "        full_method: 完整的 gRPC 方法路径。",
        "",
        "    Returns:",
        '        匹配的 ``RpcMethodPolicy`` 对象，未注册时返回 ``None``。',
        '    """',
        "    return METHOD_POLICIES.get(full_method)",
        "",
        "",
        '__all__ = ["METHOD_POLICIES", "RpcMethodPolicy", "get_method_policy"]',
        "",
    ])
    return "\n".join(lines)


def rewrite_python_imports(gen_root: Path, package_prefix: str) -> int:
    """重写生成的 Python 桩文件中的 ``tenon.*`` 导入并补齐 ``__init__.py``。

    Args:
        gen_root: 包含生成文件 ``*_pb2.py*`` 与 ``*_grpc.py`` 的根目录。
        package_prefix: 拼接到 ``tenon.`` 导入前的目标包前缀。

    Returns:
        实际被修改的生成文件数量。
    """
    # 1. 确保父包及各级生成子目录都存在 __init__.py
    # （例如 src/gen/tenon_proto -> 确保 src/gen/__init__.py 及以下各级存在）。
    if gen_root.parent.exists() and not (gen_root.parent / "__init__.py").exists():
        (gen_root.parent / "__init__.py").write_text("", encoding="utf-8")

    for directory in [gen_root, *(p for p in gen_root.rglob("*") if p.is_dir())]:
        if directory.name == "__pycache__":
            continue
        init_file = directory / "__init__.py"
        if not init_file.exists():
            init_file.write_text("", encoding="utf-8")

    # 2. 改写 *_pb2.py、*_pb2.pyi、*_grpc.py 中的 `tenon.` 模块导入与限定引用。
    from_re = re.compile(r"(?m)^(\s*from\s+)tenon\.")
    import_re = re.compile(r"(?m)^(\s*import\s+)tenon\.")
    attr_re = re.compile(rf"(?<!{re.escape(package_prefix)}\.)\btenon\.((?:common|gateway|node|internal|options)\.v1\.[A-Za-z0-9_]+_(?:pb2|grpc))")

    rewritten_count = 0
    for py_file in sorted(gen_root.rglob("*.py*")):
        if py_file.suffix not in {".py", ".pyi"}:
            continue
        if py_file.name in {"__init__.py", "method_policy.py"}:
            continue
        original = py_file.read_text(encoding="utf-8")
        updated = from_re.sub(rf"\1{package_prefix}.tenon.", original)
        updated = import_re.sub(rf"\1{package_prefix}.tenon.", updated)
        updated = attr_re.sub(rf"{package_prefix}.tenon.\1", updated)
        if updated != original:
            py_file.write_text(updated, encoding="utf-8")
            rewritten_count += 1
    return rewritten_count


def main() -> int:
    """根据命令行参数生成 Go、Panel Python 与 Node Python 三端策略表。

    Returns:
        成功时返回退出码 ``0``。

    Raises:
        SystemExit: 任意 RPC 方法缺少 ``(tenon.options.v1.security)`` 扩展时退出。
    """
    parser = argparse.ArgumentParser(description="Extract policy tables and finalize Python proto packages.")
    parser.add_argument("--descriptor", required=True, type=Path)
    parser.add_argument("--go-policy-out", required=True, type=Path)
    parser.add_argument("--panel-py-root", required=True, type=Path)
    parser.add_argument("--node-py-root", required=True, type=Path)
    args = parser.parse_args()

    policies = extract_method_policies(args.descriptor)
    missing = [p.full_method for p in policies if not p.has_security]
    if missing:
        raise SystemExit(f"ERROR: methods missing (tenon.options.v1.security): {missing}")

    args.go_policy_out.parent.mkdir(parents=True, exist_ok=True)
    args.go_policy_out.write_text(render_go_method_policy(policies), encoding="utf-8")

    py_policy_content = render_python_method_policy(policies)
    for py_root, pkg_prefix in (
        (args.panel_py_root, "src.gen.tenon_proto"),
        (args.node_py_root, "node_agent.gen.tenon_proto"),
    ):
        rewrite_python_imports(py_root, pkg_prefix)
        (py_root / "method_policy.py").write_text(py_policy_content, encoding="utf-8")

    print(f"Generated method policies for {len(policies)} RPC methods across Go, Panel, and Node.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
