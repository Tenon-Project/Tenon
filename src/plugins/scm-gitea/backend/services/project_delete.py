"""Retire exclusively owned, explicitly approved native training repositories."""

from __future__ import annotations

import hashlib
import json
import re
import time
from uuid import UUID, uuid4

from src.plugin_sdk.errors import PluginConflictError, PluginError, PluginPermissionError, PluginRateLimitError, PluginUnavailableError
from src.plugin_sdk.runtime import get_actor_user_id, get_caller_plugin_id, get_invocation_project_ids

from ..client import GiteaApiError
from ..repositories import repository_retirement_matches, repository_retirement_phase
from ..serializers import repository_slug, stable_project_organization, stable_user_name
from .membership import _has_team_permissions
from .deploy_key import DeployKeyService

_OWNER = "training-workspace"
_FIELDS = {"id", "code_repository_id", "version", "owner_plugin_id", "organization_name",
           "organization_id", "repository_name", "gitea_repository_id", "refs_sha256"}
_REQUEST = {"project_id", "approval_id", "actor_user_id", "repositories"}
_HEX = re.compile(r"[0-9a-f]{64}")
_GIT_SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_CLAIM_SECONDS = 90
_MUTATION_MARGIN_SECONDS = 45


def _uuid(value):
    if type(value) is not str or str(UUID(value)) != value:
        raise ValueError("repository retirement identity is invalid")
    return value


def _positive(value):
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError("repository retirement numeric identity is invalid")
    return value


def _trusted(project_id, *, actor_required):
    if get_caller_plugin_id() != "training-core":
        raise PluginPermissionError("only Training Core may retire managed project repositories")
    projects = get_invocation_project_ids()
    if projects and project_id not in projects:
        raise PluginPermissionError("repository retirement project scope differs")
    actor = get_actor_user_id(default=None)
    if actor_required:
        _positive(actor)
    return actor


def _normalize(payload):
    if type(payload) is not dict or set(payload) != _REQUEST:
        raise ValueError("repository retirement request is invalid")
    project_id, approval_id = _uuid(payload["project_id"]), _uuid(payload["approval_id"])
    actor = _positive(payload["actor_user_id"])
    repositories = payload["repositories"]
    if type(repositories) is not list or len(repositories) > 100:
        raise ValueError("repository retirement scope is invalid")
    result = []
    for item in repositories:
        if type(item) is not dict or set(item) != _FIELDS:
            raise ValueError("repository retirement identity is invalid")
        if item["owner_plugin_id"] != _OWNER or item["organization_name"] != stable_project_organization(project_id):
            raise PluginPermissionError("repository retirement ownership differs")
        if not isinstance(item["refs_sha256"], str) or not _HEX.fullmatch(item["refs_sha256"]):
            raise ValueError("repository retirement refs are invalid")
        result.append({
            "id": _uuid(item["id"]), "code_repository_id": _uuid(item["code_repository_id"]),
            "version": _positive(item["version"]), "owner_plugin_id": _OWNER,
            "organization_name": item["organization_name"], "organization_id": _positive(item["organization_id"]),
            "repository_name": repository_slug(item["repository_name"]),
            "gitea_repository_id": _positive(item["gitea_repository_id"]), "refs_sha256": item["refs_sha256"],
        })
    for key in ("id", "code_repository_id", "gitea_repository_id"):
        if len({item[key] for item in result}) != len(result):
            raise ValueError("duplicate repository retirement identity")
    if result != sorted(result, key=lambda item: item["id"]):
        raise ValueError("repository retirement scope is not canonical")
    return {"project_id": project_id, "approval_id": approval_id, "actor_user_id": actor, "repositories": result}


class ScopeChanged(ValueError):
    """An approved identity or Git ref set is no longer current."""


class SharedRepository(ScopeChanged):
    """A repository is not exclusively owned by this project."""


class RetirementPending(RuntimeError):
    """A reversible retirement stage must wait for other work to finish."""


class _RequestBudget:
    """Keep destructive stages below the host network sliding-window ceiling."""

    def __init__(self, client, limit=24, before_mutation=None):
        self.client = client
        self.remaining = limit
        self.before_mutation = before_mutation

    def _consume(self):
        if self.remaining <= 0:
            raise PluginRateLimitError("repository retirement stage request budget exhausted", retry_after=10)
        self.remaining -= 1

    def request(self, method, *args, **kwargs):
        self._consume()
        if method != "GET" and self.before_mutation is not None:
            self.before_mutation()
        return self.client.request(method, *args, **kwargs)

    def get_optional(self, *args, **kwargs):
        self._consume()
        return self.client.get_optional(*args, **kwargs)


def _result(project_id, state, reason=None, completed=()):
    return {"project_id": project_id, "state": state, "completed_repository_ids": sorted(completed), **({"reason": reason} if reason else {})}


class ProjectRepositoryRetirement:
    def __init__(self, *, plugin, client=None, store=None):
        self.plugin = plugin
        self.client = client
        self.store = store or plugin._data_repository()

    def _connect(self):
        if self.client is None:
            self.client = self.plugin.build_client()

    def _pages(self, path):
        # The server may clamp page size below 50: only an empty page ends
        # enumeration. Repeated IDs or a cap are never accepted as completeness.
        result, seen = [], set()
        for page in range(1, 6):
            data = self.client.request("GET", path, params={"page": page, "limit": 50})
            if type(data) is not list or len(data) > 50:
                raise ScopeChanged("Gitea repository access list is incomplete")
            if not data:
                return result
            for row in data:
                if type(row) is not dict:
                    raise ScopeChanged("Gitea repository access list is invalid")
                ident = _positive(row.get("id"))
                if ident in seen:
                    raise ScopeChanged("Gitea repository access list changed")
                seen.add(ident)
                result.append(row)
        raise ScopeChanged("Gitea repository access list exceeds its bound")

    def _organization(self, project_id):
        name = stable_project_organization(project_id)
        mapping = self.store.get_object_mapping("organization", project_id)
        if (type(mapping) is not dict or mapping.get("owner_plugin_id") != _OWNER
                or mapping.get("local_object_id") != project_id or mapping.get("gitea_owner") != name
                or mapping.get("gitea_name") != name):
            raise ScopeChanged("项目托管 Gitea 组织归属无法确认")
        organization_id = _positive(mapping.get("gitea_object_id"))
        user = self.client.request("GET", "/user")
        if type(user) is not dict or user.get("is_admin") is not True:
            raise ScopeChanged("Gitea 服务账号权限无法确认")
        service_id = _positive(user.get("id"))
        remote = self.client.request("GET", f"/orgs/{name}")
        if (type(remote) is not dict or remote.get("id") != organization_id
                or (remote.get("name") or remote.get("username")) != name):
            raise ScopeChanged("Gitea 组织身份已变化")
        return name, organization_id, service_id

    @staticmethod
    def _path(scope):
        return f"/repos/{scope['organization_name']}/{scope['repository_name']}"

    def _exact(self, scope):
        a = self.client.get_optional(self._path(scope))
        b = self.client.get_optional(f"/repositories/{scope['gitea_repository_id']}")
        if a is None and b is None:
            return None
        for remote in (a, b):
            if (type(remote) is not dict or remote.get("id") != scope["gitea_repository_id"]
                    or remote.get("name") != scope["repository_name"]
                    or type(remote.get("owner")) is not dict
                    or remote["owner"].get("id") != scope["organization_id"]
                    or remote["owner"].get("login") != scope["organization_name"]):
                raise ScopeChanged("Gitea 仓库原生身份或名称已变化，拒绝删除")
        return b

    def _refs(self, scope, remote):
        if type(remote.get("default_branch")) is not str:
            raise ScopeChanged("Gitea 默认分支无法确认")
        if remote.get("empty") is True:
            rows = []
        else:
            refs = self.client.request("GET", self._path(scope) + "/git/refs")
            if type(refs) is not list or not refs or len(refs) > 10000:
                raise ScopeChanged("Gitea refs 清单不完整")
            rows = []
            for row in refs:
                obj = row.get("object") if type(row) is dict else None
                ref = row.get("ref") if type(row) is dict else None
                sha = obj.get("sha") if type(obj) is dict else None
                kind = obj.get("type") if type(obj) is dict else None
                if (type(ref) is not str or not ref.startswith("refs/") or len(ref) > 1024
                        or type(sha) is not str or not _GIT_SHA.fullmatch(sha)
                        or kind not in {"commit", "tag", "tree", "blob"}):
                    raise ScopeChanged("Gitea refs 身份无效")
                rows.append((ref, kind, sha))
            if len({item[0] for item in rows}) != len(rows):
                raise ScopeChanged("Gitea refs 清单重复")
        payload = [remote["default_branch"], sorted(rows)]
        return hashlib.sha256(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()

    def _project_teams(self, project_id, organization, organization_id, service_id):
        # An organization created by this provider has exactly the three
        # managed project roles and an Owners team managed by the service account.
        known = {}
        for role in ("read", "write", "admin"):
            mapping = self.store.get_team_mapping(project_id, role)
            if (type(mapping) is not dict or mapping.get("project_id") != project_id
                    or mapping.get("organization_id") != organization_id
                    or mapping.get("role") != role or mapping.get("team_name") != f"sm-{role}"):
                raise ScopeChanged("Gitea 项目团队身份无法确认")
            known[_positive(mapping["team_id"])] = role
        owners = None
        roles = set()
        admin = None
        for row in self._pages(f"/orgs/{organization}/teams"):
            team_id = row["id"]
            if row.get("name") == "Owners":
                if owners is not None:
                    raise ScopeChanged("Gitea Owners 团队身份重复")
                owners = team_id
                if row.get("permission") != "owner" or any(member["id"] != service_id for member in self._pages(f"/teams/{team_id}/members")):
                    raise SharedRepository("项目组织存在独立管理员")
                continue
            role = known.get(team_id)
            if role is None or row.get("name") != f"sm-{role}" or row.get("can_create_org_repo") is not False:
                raise SharedRepository("项目组织存在非托管团队")
            permitted = _has_team_permissions(row, role) or (role == "write" and _has_team_permissions(row, "read"))
            if not permitted or row.get("includes_all_repositories") is not True:
                raise SharedRepository("项目组织团队权限已变化")
            roles.add(role)
            if role == "admin":
                admin = team_id
        if owners is None or roles != {"admin", "write", "read"} or admin is None:
            raise ScopeChanged("Gitea 项目专属团队清单不完整")
        return set(known) | {owners}, admin

    def _exclusive(self, scope, remote, teams):
        if (remote.get("private") is not True or remote.get("mirror") is not False
                or remote.get("fork") is not False or type(remote.get("forks_count")) is not int
                or remote.get("forks_count") != 0):
            raise SharedRepository("仓库不是无外部引用的私有项目仓库")
        if self._pages(self._path(scope) + "/collaborators"):
            raise SharedRepository("仓库存在直接协作者")
        # Gitea 1.26 repository-team endpoint is not paginated (unlike org-team
        # and member lists). Fetch the entire documented result exactly once.
        actual = self.client.request("GET", self._path(scope) + "/teams")
        if type(actual) is not list or not actual or len(actual) > len(teams):
            raise SharedRepository("仓库团队清单不明确")
        if any(type(item) is not dict or item.get("id") not in teams for item in actual) or len({item["id"] for item in actual}) != len(actual):
            raise SharedRepository("仓库存在非本项目团队")

    def _deploy_keys(self, project_id, scope):
        keys = self._pages(self._path(scope) + "/keys")
        if not keys:
            return keys
        rows = self.store.repository_deploy_key_inventory(scope["code_repository_id"])
        for key in keys:
            matches = [row for row in rows if row.get("key_id") == key["id"]]
            if len(matches) != 1:
                raise SharedRepository("仓库存在未托管的 Deploy Key")
            row = matches[0]
            if (row.get("project_id") != project_id or row.get("gitea_repository_id") != scope["gitea_repository_id"]
                    or row.get("organization_name") != scope["organization_name"] or row.get("repository_name") != scope["repository_name"]
                    or row.get("owner_plugin_id") not in {"training-core", "training-workspace"}
                    or row.get("state") not in {"active", "revoking"}
                    or row.get("title") != key.get("title") or row.get("read_only") != key.get("read_only")):
                raise SharedRepository("仓库 Deploy Key 消费者归属不明确")
            try:
                fingerprint = DeployKeyService.fingerprint(key.get("key"))
            except ValueError as error:
                raise SharedRepository("仓库 Deploy Key 身份无法确认") from error
            if fingerprint != row.get("key_fingerprint"):
                raise SharedRepository("仓库 Deploy Key 指纹已变化")
        return keys

    def _snapshot(self, row, project_id, organization, organization_id, teams):
        if row.get("project_id") != project_id or row.get("owner_plugin_id") != _OWNER:
            raise ScopeChanged("Gitea 仓库绑定归属不一致")
        if row.get("organization_name") != organization:
            raise ScopeChanged("Gitea 仓库绑定组织不一致")
        if row.get("webhook_secret_ref") and row["webhook_secret_ref"] != f"plugin-secret://scm-gitea/repository-webhooks/repo-{row['gitea_repository_id']}":
            raise ScopeChanged("Gitea 仓库 Webhook 凭据归属不明确")
        snapshot = {"id": _uuid(row["id"]), "code_repository_id": _uuid(row["code_repository_id"]),
                    "version": _positive(row["version"]), "owner_plugin_id": _OWNER,
                    "organization_name": organization, "organization_id": organization_id,
                    "repository_name": repository_slug(row["repository_name"]),
                    "gitea_repository_id": _positive(row["gitea_repository_id"])}
        remote = self._exact(snapshot)
        if remote is None:
            # An unreserved missing binding is not proof of a deletion.
            old = row.get("project_deletion_json")
            if row.get("state") == "deleting" and type(old) is dict and type(old.get("snapshot")) is dict:
                if all(old["snapshot"].get(key) == value for key, value in snapshot.items() if key != "version"):
                    snapshot["refs_sha256"] = old["snapshot"]["refs_sha256"]
                    return snapshot
            raise ScopeChanged("Gitea 仓库缺失且无批准删除凭证")
        self._exclusive(snapshot, remote, teams)
        self._deploy_keys(project_id, snapshot)
        snapshot["refs_sha256"] = self._refs(snapshot, remote)
        return snapshot

    def inspect(self, payload):
        if type(payload) is not dict or set(payload) != {"project_id"}:
            raise ValueError("repository inspection request is invalid")
        project_id = _uuid(payload["project_id"])
        actor = _trusted(project_id, actor_required=True)
        role = self.plugin.call_plugin_api("training-core", "training.project.access", {"user_id": actor}, project_id)
        if type(role) is not dict or role.get("project_id") != project_id or role.get("role") not in {"owner", "admin", "superuser"}:
            raise PluginPermissionError("project management is required")
        try:
            rows = [row for row in self.store.project_repository_inventory(project_id)
                    if row.get("owner_plugin_id") == _OWNER and row.get("state") != "deleted"]
            if not rows:
                return {"project_id": project_id, "repositories": []}
            if len(rows) > 100:
                raise ScopeChanged("项目仓库数量超过回收范围限制")
            self._connect()
            organization, org_id, service_id = self._organization(project_id)
            try:
                teams, _ = self._project_teams(project_id, organization, org_id, service_id)
            except SharedRepository:
                return {"project_id": project_id, "repositories": []}
            scopes = []
            for row in rows:
                if row.get("state") not in {"active", "archived", "deleting"}:
                    raise ScopeChanged("项目仓库状态不明确")
                try:
                    scopes.append(self._snapshot(row, project_id, organization, org_id, teams))
                except SharedRepository:
                    # Shared native repositories are preserved, not included in
                    # the irreversible scope shown to the project requester.
                    continue
            return {"project_id": project_id, "repositories": sorted(scopes, key=lambda item: item["id"])}
        except ScopeChanged as error:
            return {"project_id": project_id, "repositories": [], "reason": str(error)}
        except GiteaApiError as error:
            raise PluginUnavailableError("无法确认 Gitea 项目仓库清单") from error

    def _verify(self, request):
        expected = {"project_id": request["project_id"], "approval_id": request["approval_id"],
                    "actor_user_id": request["actor_user_id"], "approved": True}
        result = self.plugin.call_plugin_api("training-core", "training.project_delete.verify_repository_scope", request)
        if type(result) is not dict or result != expected or result.get("approved") is not True:
            raise PluginPermissionError("repository retirement approval differs")

    def _fence_admin_team(self, project_id, team_id, service_id):
        # The team is exclusively tied to this project in local and native
        # mappings. Never revoke direct collaborators or organization owners.
        path = f"/teams/{team_id}/members"
        members = self._pages(path)
        for member in members:
            if member["id"] == service_id:
                continue
            username = member.get("login")
            if type(username) is not str or not re.fullmatch(r"sm-u-[1-9][0-9]{0,34}", username):
                raise SharedRepository("项目管理员团队存在未知成员")
            user_id = int(username.removeprefix("sm-u-"))
            mapping = self.store.get_user_mapping(user_id)
            desired = self.store.get_desired_membership(project_id, user_id)
            if (stable_user_name(user_id) != username or type(mapping) is not dict
                    or mapping.get("username") != username or mapping.get("gitea_user_id") != member["id"]
                    or type(desired) is not dict or desired.get("username") != username
                    or desired.get("project_id") != project_id):
                raise SharedRepository("项目管理员团队成员归属不明确")
        removable = [member for member in members if member["id"] != service_id]
        for member in removable[:4]:
            try:
                self.client.request("DELETE", f"{path}/{member['login']}")
            except GiteaApiError as error:
                if error.status_code != 404:
                    raise
        # Each batch is native durable progress. Next invocation verifies the
        # remaining members again before doing another batch or archiving.
        return not removable

    def _native_current(self, project_id, scope, row, teams, *, allow_absent):
        secret = row.get("webhook_secret_ref")
        if secret and secret != f"plugin-secret://scm-gitea/repository-webhooks/repo-{scope['gitea_repository_id']}":
            raise ScopeChanged("Gitea 仓库 Webhook 凭据归属不明确")
        remote = self._exact(scope)
        if remote is None:
            if not allow_absent:
                raise ScopeChanged("Gitea 仓库缺失且无已核验删除凭证")
            return None
        self._exclusive(scope, remote, teams)
        if self._deploy_keys(project_id, scope):
            raise RetirementPending("仍有项目 Deploy Key 等待回收")
        if self._refs(scope, remote) != scope["refs_sha256"]:
            raise ScopeChanged("Git 分支或标签已变化，请重新审批")
        return remote

    def reclaim(self, payload):
        request = _normalize(payload)
        project_id = request["project_id"]
        actor = _trusted(project_id, actor_required=False)
        if actor is not None and actor != request["actor_user_id"]:
            raise PluginPermissionError("repository retirement requester differs")
        self._verify(request)
        result = self._reclaim_approved(request)
        return {**result, "repository_progress": self._progress(request, result)}

    def _progress(self, request, result):
        if not request["repositories"]:
            return []
        completed = set(result["completed_repository_ids"])
        try:
            rows = {row["id"]: row for row in self.store.project_repository_inventory(request["project_id"])}
        except (PluginError, ValueError, LookupError):
            return []
        progress = []
        for scope in request["repositories"]:
            row = rows.get(scope["id"])
            if not row or not repository_retirement_matches(row, request, scope):
                continue
            if row.get("state") == "deleted" and scope["id"] in completed:
                phase = "deleted"
            elif row.get("state") == "deleting":
                try:
                    phase = repository_retirement_phase(row)
                except (ValueError, LookupError, TypeError):
                    continue
                if phase in {"legacy", "reserved_previous"}:
                    phase = "reserved"
                if phase not in {"reserved", "checked", "archived"}:
                    continue
            else:
                continue
            progress.append({"id": scope["id"], "phase": phase})
        return progress

    def _reclaim_approved(self, request):
        project_id = request["project_id"]
        if not request["repositories"]:
            return _result(project_id, "complete")
        completed = []
        scope = None
        phase = None
        claim_id = None
        retry_not_before = None
        original_client = None
        try:
            # The reservation is a local CAS and never a physical completion.
            # Existing exact v2 deletion intents are kept unchanged and resumed.
            self.store.reserve_project_repositories(request, now=int(time.time()))
            rows = {row["id"]: row for row in self.store.project_repository_inventory(project_id)}
            outstanding = []
            for item in request["repositories"]:
                row = rows.get(item["id"])
                if not row or not repository_retirement_matches(row, request, item):
                    raise ScopeChanged("项目仓库范围已变化")
                if row.get("state") == "deleted":
                    # A committed tombstone is the per-repository dual-absence
                    # receipt. Do not repeatedly consume network on completed rows.
                    completed.append(item["id"])
                    continue
                if row.get("state") != "deleting":
                    raise ScopeChanged("项目仓库状态已变化")
                outstanding.append((item, row, repository_retirement_phase(row)))
            if not outstanding:
                return _result(project_id, "complete", completed=completed)
            # Before archive of any repository, every approved repository must
            # have its independent native preflight committed. Only one epoch's
            # work is executed; later epochs resume from the persistent phase.
            scope, row, phase = next((item for item in outstanding if item[2] in {"legacy", "reserved", "reserved_previous"}), outstanding[0])
            retry_not_before = row["project_deletion_json"].get("retry_not_before", 0)
            if type(retry_not_before) is not int or retry_not_before < 0:
                raise ScopeChanged("项目仓库重试时间无效")
            if retry_not_before > time.time():
                return _result(project_id, "pending", "等待仓库 API 限流恢复", completed=completed)
            proposed_claim = str(uuid4())
            now = int(time.time())
            row = self.store.claim_repository_retirement(request, scope, phase, proposed_claim, now, now + _CLAIM_SECONDS)
            claim_id = proposed_claim
            retry_not_before = None

            def before_mutation():
                # Host does not permit external effects inside data transactions.
                # A persisted claim fences consecutive workers; require enough
                # remaining time for the bounded native request before executing.
                self.store.assert_repository_retirement_claim(request, scope, phase, claim_id, int(time.time()), min_remaining=_MUTATION_MARGIN_SECONDS)

            def finish(next_phase):
                self.store.finish_repository_retirement(request, scope, phase, next_phase, claim_id, int(time.time()))

            self._connect()
            original_client = self.client
            self.client = _RequestBudget(original_client, before_mutation=before_mutation)
            organization, org_id, service_id = self._organization(project_id)
            if scope["organization_id"] != org_id:
                raise ScopeChanged("项目仓库组织身份已变化")
            teams, admin = self._project_teams(project_id, organization, org_id, service_id)
            if phase in {"legacy", "reserved", "reserved_previous"}:
                self._verify(request)
                self._native_current(project_id, scope, row, teams, allow_absent=phase != "reserved")
                finish("checked")
                return _result(project_id, "pending", completed=completed)
            # Drain an already claimed membership request; new upserts are
            # refused by MembershipService while the project retirement fence exists.
            if self.store.processing_project_membership(project_id):
                return _result(project_id, "pending", completed=completed)
            self._verify(request)
            if not self._fence_admin_team(project_id, admin, service_id):
                return _result(project_id, "pending", completed=completed)
            self._verify(request)
            if phase == "checked":
                remote = self._native_current(project_id, scope, row, teams, allow_absent=True)
                if remote is not None and remote.get("archived") is not True:
                    self._verify(request)
                    archived = self.client.request("PATCH", self._path(scope), json={"archived": True})
                    if type(archived) is not dict or archived.get("id") != scope["gitea_repository_id"] or archived.get("archived") is not True:
                        raise ScopeChanged("Gitea 仓库归档身份无法确认")
                finish("archived")
                return _result(project_id, "pending", completed=completed)
            if phase != "archived":
                raise ScopeChanged("项目仓库回收步骤不明确")
            secret = row.get("webhook_secret_ref")
            remote = self._native_current(project_id, scope, row, teams, allow_absent=True)
            if remote is not None:
                if remote.get("archived") is not True:
                    raise ScopeChanged("Gitea 仓库已解除归档，拒绝删除")
                # Both stable identity and name are checked immediately before
                # the name-based native delete, with the CAS claim still live.
                remote = self._exact(scope)
                if remote is None or remote.get("archived") is not True:
                    raise ScopeChanged("Gitea 仓库身份或归档状态已变化")
                self._verify(request)
                try:
                    self.client.request("DELETE", self._path(scope))
                except GiteaApiError as error:
                    if error.status_code != 404:
                        raise
            if self._exact(scope) is not None:
                raise ScopeChanged("Gitea 仓库尚未取得双重缺失回执")
            self._verify(request)
            before_mutation()
            if secret:
                self.plugin.host_delete_secret("repository-webhooks", f"repo-{scope['gitea_repository_id']}")
            before_mutation()
            self.plugin.write_audit(request["actor_user_id"], "scm.gitea.repository.project_delete", "ScmGitea",
                f"project_id={project_id} approval_id={request['approval_id']} code_repository_id={scope['code_repository_id']} gitea_repository_id={scope['gitea_repository_id']} verified_absent=true")
            finish("deleted")
            completed.append(scope["id"])
            return _result(project_id, "complete" if len(outstanding) == 1 else "pending", completed=completed)
        except PluginRateLimitError as error:
            if scope is not None:
                delay = error.retry_after if type(error.retry_after) is int and error.retry_after > 0 else 10
                retry_not_before = int(time.time()) + delay + 1
            return _result(project_id, "pending", "等待仓库 API 限流恢复", completed=completed)
        except RetirementPending as error:
            return _result(project_id, "pending", str(error), completed=completed)
        except PluginConflictError:
            return _result(project_id, "pending", completed=completed)
        except (ScopeChanged, ValueError, LookupError) as error:
            return _result(project_id, "blocked", str(error), completed=completed)
        except GiteaApiError as error:
            if error.status_code in {408, 409, 429, 500, 502, 503, 504}:
                return _result(project_id, "pending", completed=completed)
            return _result(project_id, "blocked", "Gitea 仓库回收未取得有效回执", completed=completed)
        finally:
            if original_client is not None:
                self.client = original_client
            if claim_id is not None:
                try:
                    self.store.release_repository_retirement(request, scope, phase, claim_id, retry_not_before=retry_not_before)
                except PluginConflictError:
                    pass


__all__ = ["ProjectRepositoryRetirement"]
