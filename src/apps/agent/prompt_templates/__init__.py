import json
from importlib.resources import files
from types import MappingProxyType

_ROOT = files(__package__)


def _read(name: str) -> str:
    return _ROOT.joinpath(name).read_text(encoding="utf-8").strip()


TEXT = MappingProxyType(json.loads(_read("strings.json")))
TOOL_MESSAGES = MappingProxyType(json.loads(_read("tool_messages.json")))
TOOL_ERRORS = MappingProxyType(json.loads(_read("tool_errors.json")))
TOOLS = MappingProxyType(json.loads(_read("tools.json")))
PARAMETERS = MappingProxyType(json.loads(_read("parameters.json")))
SYSTEM = _read("system.md")
EXECUTION = _read("execution.md")
PLANNING = _read("planning.md")
SESSION = _read("session.md")
RUNTIME = _read("runtime.md")
GENERAL = _read("roles/general.md")
EXPLORE = _read("roles/explore.md")
REVIEWER = _read("roles/reviewer.md")
EXECUTOR = _read("roles/executor.md")
COMPACTION = _read("compaction.md")
TITLE = _read("title.md")
RECEIPT = _read("receipt.md")
SYNTHESIS = _read("synthesis.md")
SKILLS = _read("skills.md")
ACTIVE_SKILL = _read("active_skill.md")
HANDOFF = _read("handoff.md")
RECOVERY = _read("recovery.md")

READ_ONLY = _read("read_only.md")
DISCOVERY = _read("discovery.md")
COORDINATION = _read("coordination.md")
QUESTIONS = _read("questions.md")
DELEGATION = _read("delegation.md")
OPERATIONS = _read("operations.md")
WORKSPACE = _read("workspace.md")
STEERING = _read("steering.md")
