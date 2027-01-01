from __future__ import annotations

import re
from collections.abc import Mapping

from src.apps.agent import prompt_templates as templates
from src.apps.agent.security.sanitizer import sanitize_payload


def _reason(payload, status, message):
    if payload.get("approved") is False:
        return "approval_denied"
    if payload.get("requires_approval"):
        return "approval_pending" if payload.get("approval_status") == "pending" else "approval_denied"
    if payload.get("denied_by_mode"):
        return "mode_denied"
    permission = payload.get("denied_by_permission")
    if permission or status == "denied":
        if "缺少用户身份" in message:
            return "identity_missing"
        if permission in ("owner", "skill", "delegation", "super_admin"):
            return permission
        return "permission_denied"
    if status in ("timeout", "cancelled"):
        return status
    if "不存在" in message or "找不到" in message:
        return "not_found"
    if "冲突" in message or "已变更" in message or "已更新" in message:
        return "conflict"
    if any(word in message for word in ("必须", "不能", "请提供", "无效", "缺少", "不支持", "超过")):
        return "invalid_input"
    return "execution_failed"


def model_feedback(tool: str, payload: Mapping, *, status: str = "", error: str = "",
                   call_id: str = "", risk: str = "", source: str = "") -> dict:
    data = dict(payload)
    status = status or str(data.get("outcome") or "")
    if status in ("success", "completed") and not data.get("requires_approval"):
        return data
    if not (error or data.get("error") or data.get("requires_approval") or data.get("approved") is False
            or status in ("failed", "denied", "timeout", "cancelled")):
        return data
    message = str(data.pop("error", "") or error)
    code = data.pop("failure_code", None)
    if not isinstance(code, str) or code not in templates.TOOL_ERRORS:
        code = _reason(data, status, message)
    description, recovery = templates.TOOL_ERRORS[code]
    if code == "approval_pending":
        status = "waiting_approval"
    elif code in ("approval_denied", "approval_unavailable", "two_factor_required"):
        status = "denied"
    feedback = {
        "tool": tool, "outcome": status or "failed", "error_code": code,
        "note" if code == "approval_pending" else "error": description,
        "next_step": recovery,
    }
    if call_id:
        feedback["call_id"] = call_id
    if risk:
        feedback["risk_level"] = risk
    if source:
        feedback["source"] = source
    if code in ("timeout", "already_recorded", "approval_denied", "approval_pending", "permission_denied",
                "mode_denied", "two_factor_required", "delegation", "skill", "super_admin", "owner"):
        feedback["retryable"] = False
    for key in ("denied_by_mode", "denied_by_permission", "approval_status", "approval_id", "requires_approval",
                "approved", "risk_level", "retryable", "server", "required_permission", "timeout_seconds",
                "violations", "max_bytes", "exception_type", "operation_id", "request_id", "tool_call_id"):
        if key in data:
            feedback.setdefault(key, data.pop(key))
    for key in ("tool", "outcome", "note"):
        data.pop(key, None)
    if code in ("invalid_input", "not_found", "conflict", "execution_failed", "permission_denied"):
        if message and not re.search(r"[\u3400-\u9fff]", message):
            data.setdefault("detail", message)
        elif source and source != "host":
            data.setdefault("upstream_detail", message)
        elif message:
            references = re.findall(r"[A-Za-z_][A-Za-z0-9_.:/-]*|[0-9]+(?:[.:-][0-9]+)*", message)
            if references:
                data.setdefault("references", references)
    if data:
        feedback["diagnostics"] = data
    return sanitize_payload(feedback)


def _display(value):
    if isinstance(value, Mapping):
        return ", ".join(f"{key}={_display(item)}" for key, item in value.items())
    if isinstance(value, (tuple, list)):
        return ", ".join(_display(item) for item in value)
    return str(value)


def _path(parts):
    text = ""
    for part in parts:
        if isinstance(part, int):
            text += f"[{part}]"
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", part):
            text += ("." if text else "") + part
        else:
            text += f"[{part!r}]"
    return text or templates.TOOL_MESSAGES["root"]


def _problems(issue):
    words = templates.TOOL_MESSAGES
    rule = issue["rule"]
    path = issue["path"]
    if rule == "field":
        code = issue["reason"]
        reason = words["field_errors"].get(code, words["fallback"].format(rule=code))
        yield words["field"].format(path=_path(path), problem=reason)
        return
    if rule in ("required", "additionalProperties"):
        for name in issue.get("missing", issue.get("unexpected", [])):
            problem = words[rule]
            constraints = issue.get("expected", {}).get(name)
            if constraints:
                problem += ", " + words["expected"].format(constraints=_display(constraints))
            if issue.get("allowed"):
                problem += ", " + words["allowed"].format(fields=_display(issue["allowed"]))
            yield words["field"].format(path=_path([*path, name]), problem=problem)
        return
    pattern = words.get(rule, words["fallback"]) if rule in {
        "type", "enum", "const", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
        "multipleOf", "maxLength", "minLength", "maxItems", "minItems", "minProperties",
        "maxProperties", "pattern", "uniqueItems", "oneOf", "anyOf",
    } else words["fallback"]
    problem = pattern.format(rule=rule, expected=_display(issue.get("expected")),
                             actual_type=issue.get("actual_type"), actual_size=issue.get("actual_size"))
    yield words["field"].format(path=_path(path), problem=problem)
    for child in issue.get("branches", []):
        for line in _problems(child):
            yield words["branch"].format(number=child["branch"] + 1, message=line)


def feedback_message(feedback: Mapping) -> str:
    words = templates.TOOL_MESSAGES
    code = feedback["error_code"]
    reason, next_step = templates.TOOL_ERRORS[code]
    lines = [words["header"].format(tool=feedback["tool"], code=code, reason=reason)]
    if code == "invalid_arguments":
        for issue in feedback.get("violations", []):
            lines.extend(f"- {line}" for line in _problems(issue))
    for key in ("required_permission", "denied_by_permission", "denied_by_mode", "approval_id", "timeout_seconds",
                "server", "max_bytes", "exception_type", "operation_id", "request_id", "tool_call_id"):
        if feedback.get(key) is not None:
            lines.append(f"{words[key]}: {_display(feedback[key])}")
    for key, value in feedback.get("diagnostics", {}).items():
        if value is not None:
            lines.append(f"{words.get(key, key.replace('_', ' '))}: {_display(value)}")
    if feedback.get("retryable") is False:
        lines.append(words["retry"])
    lines.append(next_step)
    return "\n".join(lines)
