#!/usr/bin/env python3
"""Three-way action registry parity checker.

Loads the protocol action registry from THREE sources and reports any drift:

1. Panel runtime registry    — ``src.apps.node_manager.protocol.export_action_specs()``
2. Node runtime registry     — ``node_agent.protocol.actions.get_all_actions()``
3. Canonical contract        — ``src/protocol-contract/actions.json``

The node registry lives in the companion repo ``Tenon-Node``, which is
checked out as this repository's ``node/`` git submodule. Its path is resolved
via (in order):
  - ``--node-repo`` CLI arg
  - ``TENON_NODE_REPO`` environment variable
  - the in-repo ``node/`` submodule directory

CLI:
    python scripts/check_action_registry_parity.py [--node-repo PATH] \
        [--contract PATH] [--json] [--report PATH]

Exit codes:
    0 — no drift
    1 — drift detected (missing actions, direction/critical mismatch,
        or protocol_version inconsistency)
    2 — operational error (e.g. node repo unreachable)
"""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONTRACT = REPO_ROOT / "src" / "protocol-contract" / "actions.json"
DEFAULT_NODE_REPO_CANDIDATES = (REPO_ROOT / "node",)


# direction normalisation

_PANEL_TO_CONTRACT_DIRECTION = {
    "server_to_node": "panel_to_node",
    "node_to_server": "node_to_panel",
    "panel_to_node": "panel_to_node",
    "node_to_panel": "node_to_panel",
    "bidirectional": "bidirectional",
}


def _normalise_direction(value: str) -> str:
    return _PANEL_TO_CONTRACT_DIRECTION.get(value, value)


# loaders

@dataclass
class ActionRow:
    action: str
    direction: str
    critical: bool
    protocol_version: int = 1


@dataclass
class ParityReport:
    panel_count: int = 0
    node_count: int = 0
    contract_count: int = 0
    missing_on_panel: list[str] = field(default_factory=list)
    missing_on_node: list[str] = field(default_factory=list)
    missing_on_contract: list[str] = field(default_factory=list)
    direction_mismatch: list[dict[str, Any]] = field(default_factory=list)
    critical_mismatch: list[dict[str, Any]] = field(default_factory=list)
    action_protocol_mismatch: list[dict[str, Any]] = field(default_factory=list)
    protocol_version: dict[str, int | None] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "panel_count": self.panel_count,
            "node_count": self.node_count,
            "contract_count": self.contract_count,
            "missing_on_panel": sorted(self.missing_on_panel),
            "missing_on_node": sorted(self.missing_on_node),
            "missing_on_contract": sorted(self.missing_on_contract),
            "direction_mismatch": self.direction_mismatch,
            "critical_mismatch": self.critical_mismatch,
            "action_protocol_mismatch": self.action_protocol_mismatch,
            "protocol_version": self.protocol_version,
        }

    def has_drift(self) -> bool:
        return any([
            self.missing_on_panel,
            self.missing_on_node,
            self.missing_on_contract,
            self.direction_mismatch,
            self.critical_mismatch,
            self.action_protocol_mismatch,
            self.protocol_version.get("contract") != self.protocol_version.get("node_handshake"),
        ])


def _ensure_django_ready() -> None:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")
    # Allow loading without prod-secret validation.
    os.environ.setdefault("DEBUG", "True")
    repo_str = str(REPO_ROOT)
    if repo_str not in sys.path:
        sys.path.insert(0, repo_str)
    import django  # local import to keep startup cheap when only --help is used
    from django.apps import apps as django_apps

    if not django_apps.ready:
        django.setup()


def load_panel_actions() -> dict[str, ActionRow]:
    _ensure_django_ready()
    from src.apps.node_manager.protocol import export_action_specs

    return {
        row["action"]: ActionRow(
            action=row["action"],
            direction=_normalise_direction(row["direction"]),
            critical=bool(row["critical"]),
            protocol_version=int(row.get("protocol_version", 1)),
        )
        for row in export_action_specs()
    }


def _resolve_node_repo(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit).resolve()
        if not path.exists():
            raise FileNotFoundError(f"--node-repo path does not exist: {path}")
        return path
    env_path = os.environ.get("TENON_NODE_REPO")
    if env_path:
        path = Path(env_path).resolve()
        if path.exists():
            return path
    for candidate in DEFAULT_NODE_REPO_CANDIDATES:
        if candidate.exists():
            return candidate.resolve()
    raise FileNotFoundError(
        "Could not locate the Tenon-Node submodule at ./node; "
        "run `git submodule update --init node`, or set TENON_NODE_REPO "
        "or pass --node-repo."
    )


def load_node_actions(node_repo: Path) -> dict[str, ActionRow]:
    """Import node_agent.protocol.actions from the node submodule.

    Uses path injection — the module has no Django/aiohttp side effects on
    import. Falls back to AST parsing if the import fails, so CI remains green
    even when the node repo's deps are absent.

    The module is resolved against ``node_repo`` explicitly rather than via
    ``sys.modules``: other tests inject a checkout path into ``sys.path``, and
    reloading an already-imported module would silently measure the wrong
    repository.
    """
    repo_str = str(node_repo)
    try:
        # 目标仓必须排在 sys.path 首位：测试会话里可能有别的模块把另一个
        # checkout 注入过 sys.path，稍微靠后就会被抢先解析。
        while repo_str in sys.path:
            sys.path.remove(repo_str)
        sys.path.insert(0, repo_str)
        loaded = sys.modules.get("node_agent.protocol.actions")
        loaded_file = Path(loaded.__file__).resolve() if loaded is not None and loaded.__file__ else None
        expected_file = (node_repo / "node_agent" / "protocol" / "actions.py").resolve()
        if loaded_file == expected_file:
            module = importlib.reload(loaded)
        else:
            _drop_node_agent_modules()
            module = importlib.import_module("node_agent.protocol.actions")
    except Exception:  # pragma: no cover - AST fallback is documented escape hatch
        return _ast_load_node_actions(node_repo)
    rows: dict[str, ActionRow] = {}
    for name, spec in module.get_all_actions().items():
        rows[name] = ActionRow(
            action=name,
            direction=_normalise_direction(spec.direction),
            critical=bool(spec.critical),
            protocol_version=int(spec.protocol_version),
        )
    return rows


def _drop_node_agent_modules() -> None:
    """清掉已加载的 node_agent 模块，让下一次 import 重新按 sys.path 解析。"""
    for name in [key for key in sys.modules if key == "node_agent" or key.startswith("node_agent.")]:
        del sys.modules[name]


_BULK_RE = re.compile(
    r"_bulk\(\s*\(([^)]*)\)\s*,\s*\"([a-z_]+)\"\s*"
    r"(?:,\s*(True|False))?(?:\s*,\s*\"[^\"]*\")?\s*\)",
    re.MULTILINE,
)
_REGISTER_RE = re.compile(
    r"register\(\s*ActionSpec\(\s*action=\"([^\"]+)\"\s*,\s*"
    r"direction=\"([a-z_]+)\"(?:\s*,\s*critical=(True|False))?"
    r"(?:\s*,\s*protocol_version=(\d+))?",
    re.MULTILINE,
)


def _ast_load_node_actions(node_repo: Path) -> dict[str, ActionRow]:
    """Fallback path: regex-scan actions.py when the python import fails."""
    src_path = node_repo / "node_agent" / "protocol" / "actions.py"
    text = src_path.read_text(encoding="utf-8")
    rows: dict[str, ActionRow] = {}
    for tuple_body, direction, critical_token in _BULK_RE.findall(text):
        critical = critical_token == "True"
        for raw in re.findall(r"\"([^\"]+)\"", tuple_body):
            rows[raw] = ActionRow(
                action=raw,
                direction=_normalise_direction(direction),
                critical=critical,
                protocol_version=1,
            )
    for action, direction, critical_token, version_token in _REGISTER_RE.findall(text):
        rows[action] = ActionRow(
            action=action,
            direction=_normalise_direction(direction),
            critical=critical_token == "True",
            protocol_version=int(version_token) if version_token else 1,
        )
    return rows


def load_contract(path: Path) -> tuple[dict[str, ActionRow], int]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    rows = {
        entry["action"]: ActionRow(
            action=entry["action"],
            direction=_normalise_direction(entry["direction"]),
            critical=bool(entry["critical"]),
            protocol_version=int(entry.get("protocol_version", 1)),
        )
        for entry in payload["actions"]
    }
    return rows, int(payload["protocol_version"])


_HANDSHAKE_VERSION_RE = re.compile(r"\"protocol_version\"\s*:\s*(\d+)")
#: 握手引用常量时，到常量定义处取值。只认字面量会让 `node_handshake` 变成
#: null 而版本校验静默失效——面板与节点按不同版本协商也没人发现。
_HANDSHAKE_CONSTANT_RE = re.compile(r"\"protocol_version\"\s*:\s*PROTOCOL_VERSION\b")
_CLI_VERSION_RE = re.compile(r"^PROTOCOL_VERSION\s*=\s*(\d+)", re.MULTILINE)
#: 两个握手通道版本不一致时的哨兵值（不会等于任何真实协议版本）。
_HANDSHAKE_CONFLICT = -1


def _parse_handshake_version(node_repo: Path) -> int | None:
    # 两个通道客户端都在发握手：只校验其中一个会让另一条通道的版本漂移
    # 漏检（multi_channel 客户端在双通道模式下才被使用）。
    versions: list[int | None] = []
    for name in ("websocket_client.py", "multi_channel_client.py"):
        candidate = node_repo / "node_agent" / "transport" / name
        if not candidate.exists():
            # **缺文件同样算未解析**：跳过它会让剩下的那份单独通过校验，
            # 而真实部署里另一条通道可能仍发旧版本。
            versions.append(None)
            continue
        versions.append(_handshake_version_of(candidate, node_repo))
    # 循环对两份客户端都会追加一项（缺失也追加 None），这里不可能为空。
    # 任一通道**解析不出**版本也是冲突：28/未解析之前会报 28，把漏改掩盖。
    if any(version is None for version in versions):
        return _HANDSHAKE_CONFLICT
    if len(set(versions)) > 1:
        return _HANDSHAKE_CONFLICT
    return versions[0]


def _handshake_version_of(candidate: Path, node_repo: Path) -> int | None:
    """从单个通道客户端解析握手协议版本（字面量或常量引用）。"""
    source = candidate.read_text(encoding="utf-8")
    match = _HANDSHAKE_VERSION_RE.search(source)
    if match:
        return int(match.group(1))
    if _HANDSHAKE_CONSTANT_RE.search(source):
        shared = node_repo / "node_agent" / "cli" / "shared.py"
        if not shared.exists():
            return None
        constant = _CLI_VERSION_RE.search(shared.read_text(encoding="utf-8"))
        return int(constant.group(1)) if constant else None
    return None


# comparison

def compute_report(
    panel: dict[str, ActionRow],
    node: dict[str, ActionRow],
    contract: dict[str, ActionRow],
    contract_protocol_version: int,
    node_handshake_version: int | None,
) -> ParityReport:
    report = ParityReport(
        panel_count=len(panel),
        node_count=len(node),
        contract_count=len(contract),
    )
    all_actions = set(panel) | set(node) | set(contract)
    for action in all_actions:
        present_panel = action in panel
        present_node = action in node
        present_contract = action in contract
        if not present_panel:
            report.missing_on_panel.append(action)
        if not present_node:
            report.missing_on_node.append(action)
        if not present_contract:
            report.missing_on_contract.append(action)

    common = set(panel) & set(node) & set(contract)
    for action in sorted(common):
        p = panel[action]
        n = node[action]
        c = contract[action]
        directions = {"panel": p.direction, "node": n.direction, "contract": c.direction}
        if len(set(directions.values())) > 1:
            report.direction_mismatch.append({"action": action, **directions})
        criticals = {"panel": p.critical, "node": n.critical, "contract": c.critical}
        if len(set(criticals.values())) > 1:
            report.critical_mismatch.append({"action": action, **criticals})
        action_versions = {
            "panel": p.protocol_version,
            "node": n.protocol_version,
            "contract": c.protocol_version,
        }
        if len(set(action_versions.values())) > 1:
            report.action_protocol_mismatch.append({"action": action, **action_versions})

    report.protocol_version = {
        "contract": contract_protocol_version,
        "node_handshake": node_handshake_version,
    }
    return report


# CLI

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--node-repo", help="Path to the node submodule (defaults to ./node)")
    p.add_argument("--contract", default=str(DEFAULT_CONTRACT), help="Path to protocol-contract/actions.json")
    p.add_argument("--json", action="store_true", help="Output JSON (default: pretty-printed)")
    p.add_argument("--report", help="Also write the JSON report to this path")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        node_repo = _resolve_node_repo(args.node_repo)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    contract_path = Path(args.contract).resolve()
    if not contract_path.exists():
        print(f"error: contract not found at {contract_path}", file=sys.stderr)
        return 2

    panel = load_panel_actions()
    node = load_node_actions(node_repo)
    contract, contract_version = load_contract(contract_path)
    handshake_version = _parse_handshake_version(node_repo)

    report = compute_report(panel, node, contract, contract_version, handshake_version)
    payload = report.as_dict()
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    print(text)
    if args.report:
        Path(args.report).write_text(text, encoding="utf-8")
    return 1 if report.has_drift() else 0


if __name__ == "__main__":
    raise SystemExit(main())
