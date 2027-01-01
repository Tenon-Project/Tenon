"""会话与消息 API。

归属校验的落实方式：每个 handler 都先 `current_user(request)`，再把
`user` 传给仓储。仓储内部按 `user=user` 过滤并抛 `NotFound`（不是 403），
因此不存在"用别人的会话 id 试探存在性"的通道。
"""
from __future__ import annotations

from rest_framework.request import Request

from src.apps.agent import repositories as repo
from src.apps.agent.api.common import (
    conflict,
    current_user,
    forbidden,
    invalid,
    not_found,
)
from src.apps.agent.contracts import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE
from src.apps.agent.llm import (
    available_selection_keys,
    list_available_models,
    model_selection_key,
    split_model_selection,
)
from src.apps.agent.services.model_access import ensure_model_allowed, filter_allowed_selections
from src.util.response_serializers import api_success
from src.apps.agent.tools.modes import session_permission_mode


#: 搜索结果摘要的上下文半径（字符）；只回显命中片段而非整条消息。
_SEARCH_SNIPPET_RADIUS = 60
#: 搜索词长度上限。
_SEARCH_QUERY_MAX_CHARS = 100


def _session_payload(session, run_state: dict[str, object] | None = None) -> dict[str, object]:
    """把会话实例投影成响应体。

    Args:
        session: `AgentSession` 实例。
        run_state: 会话最近一次运行的快照；None 表示该会话还没有运行记录。

    Returns:
        dict[str, object]：前端需要的展示字段；不含内部元数据。
    """
    payload: dict[str, object] = {
        "id": str(session.pk),
        "title": session.title,
        "state": session.state,
        "mode": session.mode,
        "permission_mode": session_permission_mode(session.mode, session.metadata),
        "provider_key": session.provider_key,
        "model_name": session.model_name,
        "version": int(session.version or 1),
        "pinned":session.pinned_at is not None,
        "fork_source_id":str(session.fork_source_id) if session.fork_source_id else "",
        "created_at": session.created_at.isoformat() if session.created_at else "",
        "updated_at": session.updated_at.isoformat() if session.updated_at else "",
    }
    if run_state is not None:
        payload["run_state"] = run_state
    return payload


def _latest_run_states(session_ids: list[int]) -> dict[int, dict[str, object]]:
    """取每个会话最近一次运行的状态。

    前端的"运行中/已完成"标记原来是纯客户端内存态：终态事件只发给持有
    运行的那条连接，别的连接（浮窗 / 多标签）和刷新后的页面都拿不到，
    侧栏会永远停在"处理中"。会话列表直接携带服务端权威状态，前端加载
    时即可收敛。

    Args:
        session_ids: 会话主键列表。

    Returns:
        dict[int, dict[str, object]]：会话主键 → `run_state` 快照（run_id / status / started_at / ended_at）。
    """
    from django.db.models import Max

    from src.apps.agent.models import AgentRun

    if not session_ids:
        return {}
    latest_ids = list(
        AgentRun.objects.filter(session_id__in=session_ids)
        .values("session_id")
        .annotate(latest_id=Max("id"))
        .values_list("latest_id", flat=True),
    )
    if not latest_ids:
        return {}
    states: dict[int, dict[str, object]] = {}
    runs = AgentRun.objects.filter(pk__in=latest_ids).only(
        "id", "session_id", "status", "started_at", "completed_at",
    )
    for run in runs:
        states[int(run.session_id)] = {
            "run_id": str(run.pk),
            "status": str(run.status),
            "started_at": run.started_at.isoformat() if run.started_at else "",
            "ended_at": run.completed_at.isoformat() if run.completed_at else "",
        }
    return states


def _message_payload(message) -> dict[str, object]:
    """把消息实例投影成响应体。

    `run_id` 与 `metadata` 必须返回：前端用它们对齐历史消息与实时流式事件的
    身份（`eventId`）。缺 `run_id` 时历史与流式是两条不同事件，刷新后同一段
    回答会重复渲染；缺 `metadata` 会丢掉运行时间与思考内容。
    """
    return {
        "id": str(message.pk),
        "role": message.role,
        "content": message.content_redacted,
        "tool_calls": message.tool_calls,
        "tool_call_id": message.tool_call_id,
        "run_id": str(message.run_id) if message.run_id else "",
        "metadata": dict(message.metadata or {}),
        "seq": int(message.seq or 0),
        "created_at": message.created_at.isoformat() if message.created_at else "",
    }


def _search_snippet(content: str, needle: str) -> str:
    """截取命中位置附近的片段，避免整条消息进入搜索结果。

    Args:
        content: 消息正文。
        needle: 搜索词。

    Returns:
        str：带省略号的片段。
    """
    lowered = content.lower()
    index = lowered.find(needle.lower())
    if index < 0:
        head = content[:_SEARCH_SNIPPET_RADIUS * 2]
        return f"{head}…" if len(content) > len(head) else head
    start = max(0, index - _SEARCH_SNIPPET_RADIUS)
    end = min(len(content), index + len(needle) + _SEARCH_SNIPPET_RADIUS)
    fragment = content[start:end]
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(content) else ""
    return f"{prefix}{fragment}{suffix}"


def sessions(request: Request):
    """列出或创建当前用户的会话。

    Args:
        request: GET 列出；POST 创建。

    Returns:
        Response：会话列表或新建会话。
    """
    user = current_user(request)
    if request.method.upper() == "GET":
        from src.apps.agent.services.session_lifecycle import list_sessions_page

        data=request.validated_data
        page=list_sessions_page(user,state=data["state"],page=data["currentPage"],size=data["pageSize"])
        records=page.records
        run_states = _latest_run_states([int(item.pk) for item in records])
        return api_success({
            "list": [
                _session_payload(item, run_states.get(int(item.pk)))
                for item in records
            ],
            "maxPage": page.max_page,
            "currentPage": page.current_page,
            "total":page.total,
        })

    data = request.validated_data
    idempotency_key = str(data.get("idempotency_key") or "").strip() or None
    try:
        session = repo.create_session(
            user,
            title=str(data.get("title") or "").strip(),
            mode=str(data.get("mode") or "build"),
            idempotency_key=idempotency_key,
        )
    except repo.VersionConflict as error:
        return conflict(str(error))
    return api_success(_session_payload(session))


def session_detail(request: Request, session_id: str):
    """读取、更新或软删除单个会话。

    Args:
        request: GET 读取；PATCH 更新；DELETE 软删除。
        session_id: 会话主键。

    Returns:
        Response：会话投影或错误。
    """
    user = current_user(request)
    try:
        session = repo.get_session(user, session_id)
    except repo.NotFound as error:
        return not_found(str(error))

    method = request.method.upper()
    if method == "GET":
        return api_success(_session_payload(session))
    if method == "PATCH":
        return _update_session(request, user, session)
    if method != "DELETE":
        return invalid("请求方法无效")
    return _delete_session(request, user, session)


def _update_session(request: Request, user, session):
    """更新会话的标题或模型选择。

    模型必须属于当前可用的已启用供应商；未知选择直接拒绝，**不回落到默认
    模型**——静默换模型会让用户以为自己在用某个模型而实际不是。
    """
    data = request.validated_data
    updates: dict[str, object] = {}
    if "permission_mode" in data:
        from src.apps.agent.services.session_policy import change_permission_mode
        try:
            updated = change_permission_mode(user, str(session.pk), permission_mode=data["permission_mode"], expected_version=data["expected_version"])
        except repo.VersionConflict as error:
            return conflict(str(error))
        except repo.NotFound as error:
            return not_found(str(error))
        except ValueError as error:
            return invalid(str(error))
        return api_success(_session_payload(updated))

    if "provider_key" in data:
        raw = str(data.get("provider_key") or "").strip()
        if not raw:
            # 显式清空选择：会话回到"跟随默认供应商"的状态。
            updates["provider_key"] = ""
            updates["model_name"] = ""
        else:
            provider_key, inline_model = split_model_selection(raw)
            requested_model = str(data.get("model_name") or "").strip() or inline_model
            if not provider_key:
                return invalid("供应商标识不能为空")
            selection = model_selection_key(provider_key, requested_model) if requested_model else provider_key
            available = available_selection_keys()
            if selection not in available:
                # 未指定模型时接受该供应商下的任一模型（选择器可能传供应商级键）。
                matched = next(
                    (key for key in available if key == selection or key.startswith(f"{selection}::")),
                    "",
                )
                if not matched:
                    return invalid("该模型不可用，请重新选择")
                selection = matched
                _provider, matched_model = split_model_selection(selection)
                requested_model = matched_model
            try:
                ensure_model_allowed(int(user.id), provider_key, requested_model)
            except PermissionError as error:
                return forbidden(str(error))
            updates["provider_key"] = provider_key
            if requested_model:
                updates["model_name"] = requested_model

    if "title" in data:
        updates["title"] = str(data.get("title") or "")

    if not updates:
        return api_success(_session_payload(session))

    expected_version = int(data.get("expected_version") or session.version or 1)
    try:
        updated = repo.update_session(
            user, session.pk, expected_version=expected_version, **updates,
        )
    except repo.VersionConflict as error:
        return conflict(str(error))
    except repo.NotFound as error:
        return not_found(str(error))
    except ValueError as error:
        return invalid(str(error))
    return api_success(_session_payload(updated))


def _delete_session(request: Request, user, session):
    """软删除会话（幂等：已删除时直接返回当前状态）。"""
    data = request.validated_data
    if session.state == "deleted":
        return api_success(_session_payload(session))
    try:
        deleted = repo.delete_session(
            user, session.pk, expected_version=int(data["expected_version"]),
        )
    except repo.VersionConflict as error:
        return conflict(str(error))
    except repo.NotFound as error:
        return not_found(str(error))
    return api_success(_session_payload(deleted))


def session_messages(request: Request, session_id: str):
    """读取会话消息，支持「加载更早」分页。

    初始页返回**最新**一批（长会话优先看到最近内容）；带 `before_seq` 时
    返回该游标之前更早的一页。

    Args:
        request: GET 请求。
        session_id: 会话主键。

    Returns:
        Response：消息分页。
    """
    user = current_user(request)
    data = request.validated_data
    limit = max(1, min(int(data.get("limit") or DEFAULT_PAGE_SIZE), MAX_PAGE_SIZE))
    before_seq = data.get("before_seq")
    try:
        repo.get_session(user, session_id)
        watermark = repo.latest_message_seq(session_id)
        records = repo.list_messages(
            user, session_id, limit=limit,
            before_seq=int(before_seq) if before_seq is not None else None,
            through_seq=watermark,
        )
    except repo.NotFound as error:
        return not_found(str(error))

    return api_success({
        "list": [_message_payload(item) for item in records],
        "questions": _session_questions(user.id, session_id, [item.run_id for item in records if item.run_id is not None]),
        "context": _session_context(user.id, session_id),
        "maxPage": 1,
        "currentPage": 1,
        # 本页最早的序号大于 1，说明还有更早消息可加载。
        "has_more": bool(records) and bool(repo.list_messages(user, session_id, limit=1, before_seq=int(records[0].seq), through_seq=watermark)),
        "before_seq": int(records[0].seq) if records else None,
        # 重放水位就是消息序号：事件表已并入消息表。
        "latest_event_sequence": watermark,
    })


def _session_questions(user_id: int, session_id: str, run_ids: list[int]) -> list[dict[str, object]]:
    """从同一授权会话恢复结构化提问。"""
    from src.apps.agent.services.questions import list_questions

    return list_questions(user_id, session_id, run_ids=run_ids)


def _session_context(user_id: int, session_id: str) -> dict[str, object] | None:
    """恢复已授权会话的真实上下文用量。"""
    from src.apps.agent.services.context_usage import latest_context

    return latest_context(user_id, session_id)


def steer_run(request: Request, session_id: int):
    from src.apps.agent.services.workflow import steer

    try:
        return api_success(steer(current_user(request), session_id, **request.validated_data))
    except repo.NotFound as error:
        return not_found(str(error))
    except repo.VersionConflict as error:
        return conflict(str(error))
    except PermissionError as error:
        return forbidden(str(error))


def session_workflow(request: Request, session_id: int):
    """读取当前会话的授权工作流状态。"""
    from src.apps.agent.services.workflow import read_workflow

    try:
        return api_success(read_workflow(current_user(request),session_id))
    except repo.NotFound as error:
        return not_found(str(error))


def tool_catalog(request:Request):
    """读取当前用户实际可用的工具。"""
    from src.apps.agent.services.tool_catalog import available_tools,configuration_tools
    from src.apps.agent.services.planning import get_workflow_session
    from src.apps.agent.tools.modes import PermissionMode,session_permission_mode

    user=current_user(request)
    session_id=request.validated_data.get("session_id")
    mode=PermissionMode.PLAN
    if request.validated_data.get("purpose")=="configuration":
        # 配置目录是管理面（技能/子智能体/指令/MCP/连接器配置共用的工具枚举），
        # useAgent 不构成放行条件；技能工具范围的校验走 extensions 的
        # configuration_tools（按本人授权收窄），两者权限语义不同。
        from src.apps.core.authz.service import default_authorization_service

        try:
            default_authorization_service.require_user_permission(
                user,
                [
                    "agent.manage",
                    "agent.subagent.manage",
                    "agent.instructions.manage",
                    "agent.skill.manage",
                    "agent.mcp.manage",
                ],
            )
        except PermissionError:
            from src.apps.agent.api.common import forbidden

            return forbidden("没有管理工具配置的权限")
        try:
            specs = configuration_tools(user)
        except PermissionError:
            from src.apps.agent.api.common import forbidden

            return forbidden("没有管理工具配置的权限")
        if session_id is not None: return invalid("配置目录不接受会话参数")
        return api_success({"list":[{"name":spec.name,"description":spec.description,"category":spec.category,"risk_level":spec.risk_level.value,"source_plugin_id":spec.plugin_id or "host"} for spec in specs]})
    if session_id is not None:
        try: session=get_workflow_session(user,session_id)
        except repo.NotFound as error: return not_found(str(error))
        mode=session_permission_mode(session.mode,session.metadata)
    try:
        specs=available_tools(user,mode)
    except PermissionError:
        from src.apps.agent.api.common import forbidden

        return forbidden("没有使用 Agent 的权限")
    return api_success({"list":[{"name":spec.name,"description":spec.description,"category":spec.category,"risk_level":spec.risk_level.value,"source_plugin_id":spec.plugin_id or "host"} for spec in specs]})


def session_search(request: Request):
    """跨会话搜索：标题匹配 + 消息内容命中片段，结果有界。

    标题与正文均在数据库按用户归属过滤，只返回有限的命中片段。

    Args:
        request: GET 请求，`q` 为搜索词。

    Returns:
        Response：搜索结果列表。
    """
    user = current_user(request)
    data = request.validated_data
    needle = str(data.get("q") or "").strip()
    if not needle:
        return invalid("搜索词不能为空")
    if len(needle) > _SEARCH_QUERY_MAX_CHARS:
        needle = needle[:_SEARCH_QUERY_MAX_CHARS]
    limit = max(1, min(int(data.get("limit") or 20), 50))

    items: list[dict[str, object]] = []
    messages = repo.search_user_messages(int(user.id), needle, limit=limit)
    for message in messages:
        if len(items) >= limit:
            break
        session = message.session
        items.append({
            "session_id": str(message.session_id),
            "session_title": session.title if session else "",
            "state":session.state,
            "pinned":session.pinned_at is not None,
            "match_type": "content",
            "message_id": str(message.pk),
            "role": message.role,
            "snippet": _search_snippet(message.content_redacted, needle),
            "created_at": message.created_at.isoformat(),
        })

    matched_sessions={item["session_id"] for item in items}
    if len(items)<limit:
        for session in repo.search_session_titles(int(user.id),needle,limit=limit):
            if str(session.pk) in matched_sessions:
                continue
            items.append({
                "session_id":str(session.pk),
                "session_title":session.title,
                "state":session.state,
                "pinned":session.pinned_at is not None,
                "match_type":"title",
                "message_id":"",
                "role":"",
                "snippet":session.title,
                "created_at":session.created_at.isoformat(),
            })
            if len(items)>=limit:
                break

    return api_success({
        "list": items[:limit],
        "query": needle,
        "maxPage": 1,
        "currentPage": 1,
    })


def models(request: Request):
    """列出当前用户可选的模型。

    只返回展示与选择所需字段；端点地址与凭据属于内部配置，绝不下发。

    Args:
        request: GET 请求。

    Returns:
        Response：可选模型列表与默认选择键。
    """
    user = current_user(request)
    entries = filter_allowed_selections(int(user.id), list_available_models())
    default_key = next((item["selection_key"] for item in entries if item["is_default"]), "")
    if not default_key and entries:
        default_key = str(entries[0]["selection_key"])
    return api_success({
        "models": entries,
        "default_selection": default_key,
    })


__all__ = [
    "models",
    "session_detail",
    "session_messages",
    "session_search",
    "sessions",
]
