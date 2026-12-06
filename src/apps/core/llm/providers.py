"""LLM 供应商仓储与凭据服务。

职责边界：
- `LLMProviderRepository` 只做数据访问与不变式维护（唯一默认、版本递增）
- `LLMProviderCredentialService` 负责凭据的加密存取，明文只在本模块内出现，
  任何返回值都不携带明文

所有写操作必须在调用方的事务边界内完成；本模块不自行开启跨模型事务。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Mapping

from django.db import IntegrityError, transaction

from src.apps.core.llm.models import LLMProvider, LLMProviderSecret

#: 供应商标识规则：小写字母开头，可含数字、下划线、连字符。
PROVIDER_KEY_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{0,99}$")

#: 模型目录条目允许的字段；未知字段直接拒绝，避免任意结构流入运行路径。
MODEL_ENTRY_FIELDS = frozenset({
    "id", "name", "display_name", "context_window", "max_output_tokens",
    "input_types", "supports_tools", "enabled",
    "supports_reasoning", "reasoning_levels",
})

#: 支持的模型输入类型（多模态能力的显式声明）。
INPUT_TYPES = frozenset({"text", "image"})

#: 思考档位白名单（与适配器 `_thinking_mode` 的取值一致）。
REASONING_LEVELS = frozenset({"off", "low", "medium", "high", "max", "xhigh"})

#: 凭据加密时的命名空间；用于派生密钥，改动会让已有凭据无法解密。
CREDENTIAL_NAMESPACE = "llm_provider"

#: 上限，防止异常输入撑爆存储。
MAX_MODELS = 200
MAX_CONTEXT_WINDOW = 10_000_000
MAX_OUTPUT_TOKENS = 1_000_000


class ProviderValidationError(ValueError):
    """供应商输入不合法。"""


@dataclass(frozen=True)
class ValidatedModelEntry:
    """一条通过校验的模型目录条目。"""

    id: str
    name: str
    display_name: str
    context_window: int
    max_output_tokens: int
    input_types: tuple[str, ...]
    supports_tools: bool
    enabled: bool
    #: 是否支持思考（reasoning）；False 时调用方不得传思考参数。
    supports_reasoning: bool = False
    #: 声明支持的思考档位（supports_reasoning=False 时恒为空）。
    reasoning_levels: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, object]:
        """转成可 JSON 序列化的目录条目。"""
        return {
            "id": self.id,
            "name": self.name,
            "display_name": self.display_name,
            "context_window": self.context_window,
            "max_output_tokens": self.max_output_tokens,
            "input_types": list(self.input_types),
            "supports_tools": self.supports_tools,
            "enabled": self.enabled,
            "supports_reasoning": self.supports_reasoning,
            "reasoning_levels": list(self.reasoning_levels),
        }


def validate_provider_key(value: str) -> str:
    """校验供应商标识。

    Parameters
    ----------
    value:
        用户输入的标识。

    Returns
    -------
    str
        去空白后的标识。

    Raises
    ------
    ProviderValidationError
        格式不合法时抛出。
    """
    key = str(value or "").strip()
    if not PROVIDER_KEY_PATTERN.fullmatch(key):
        raise ProviderValidationError("供应商标识只能用小写字母开头，可含数字、下划线与连字符")
    return key


def validate_base_url(value: str) -> str:
    """校验 API 地址。

    内网自建推理服务常见明文 http（如 ``http://192.168.100.10:9292``），
    因此不强制 TLS；但必须是 http/https 绝对地址且不含空白或控制字符，
    避免相对路径或 ``file://`` 之类的协议进入模型构造。

    Parameters
    ----------
    value:
        API 地址。

    Returns
    -------
    str
        去空白后的地址。

    Raises
    ------
    ProviderValidationError
        协议或格式不合法时抛出。
    """
    url = str(value or "").strip()
    if not url or len(url) > 500:
        raise ProviderValidationError("API 地址不能为空且长度不超过 500")
    lowered = url.lower()
    if not (lowered.startswith("http://") or lowered.startswith("https://")):
        raise ProviderValidationError("API 地址必须以 http:// 或 https:// 开头")
    if any(character.isspace() or ord(character) < 0x20 for character in url):
        raise ProviderValidationError("API 地址不能包含空白或控制字符")
    return url


def validate_models(raw: object) -> list[ValidatedModelEntry]:
    """校验并规范化模型目录。

    Parameters
    ----------
    raw:
        请求里的模型目录数组；``None`` 或空表示不配置模型。

    Returns
    -------
    list[ValidatedModelEntry]
        规范化后的条目，顺序即展示顺序。

    Raises
    ------
    ProviderValidationError
        结构非法、字段越界或模型标识重复时抛出。
    """
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ProviderValidationError("模型目录必须是数组")
    if len(raw) > MAX_MODELS:
        raise ProviderValidationError(f"模型数量不能超过 {MAX_MODELS}")

    seen: set[str] = set()
    entries: list[ValidatedModelEntry] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise ProviderValidationError("模型条目必须是对象")
        unknown = set(item) - MODEL_ENTRY_FIELDS
        if unknown:
            raise ProviderValidationError(f"模型条目包含未知字段: {sorted(unknown)}")
        name = str(item.get("name") or "").strip()
        if not name or len(name) > 200:
            raise ProviderValidationError("模型标识不能为空且长度不超过 200")
        if name in seen:
            raise ProviderValidationError(f"模型重复: {name}")
        seen.add(name)

        input_types = item.get("input_types")
        if input_types is None:
            types: tuple[str, ...] = ("text",)
        elif isinstance(input_types, (list, tuple)) and input_types:
            types = tuple(str(value) for value in input_types)
        else:
            raise ProviderValidationError("模型的输入类型无效")
        if set(types) - INPUT_TYPES:
            raise ProviderValidationError("模型的输入类型只能是 text / image")

        try:
            context_window = int(item.get("context_window") or 0)
            max_output = int(item.get("max_output_tokens") or 0)
        except (TypeError, ValueError) as exc:
            raise ProviderValidationError("模型的上下文窗口与输出上限必须是整数") from exc
        if not 0 <= context_window <= MAX_CONTEXT_WINDOW:
            raise ProviderValidationError("模型的上下文窗口超出范围")
        if not 0 <= max_output <= MAX_OUTPUT_TOKENS:
            raise ProviderValidationError("模型的最大输出 token 超出范围")

        raw_levels = item.get("reasoning_levels")
        if raw_levels is None:
            levels: tuple[str, ...] = ()
        elif isinstance(raw_levels, (list, tuple)):
            levels = tuple(str(value).strip().lower() for value in raw_levels if str(value).strip())
        else:
            raise ProviderValidationError("模型的思考档位必须是数组")
        unknown_levels = set(levels) - REASONING_LEVELS
        if unknown_levels:
            raise ProviderValidationError(
                f"模型的思考档位只能是 {', '.join(sorted(REASONING_LEVELS))}"
            )
        if len(set(levels)) != len(levels):
            raise ProviderValidationError("模型的思考档位不能重复")
        # 支持思考由档位派生：levels 非空即支持，全空即不支持——调用方
        # 只需要维护一个下拉多选，不需要单独的布尔开关。
        supports_reasoning = bool(levels)

        entries.append(ValidatedModelEntry(
            id=str(item.get("id") or name),
            name=name,
            display_name=str(item.get("display_name") or "").strip() or name,
            context_window=context_window,
            max_output_tokens=max_output,
            input_types=types,
            supports_tools=bool(item.get("supports_tools", True)),
            enabled=bool(item.get("enabled", True)),
            supports_reasoning=supports_reasoning,
            reasoning_levels=levels,
        ))
    return entries


class LLMProviderCredentialService:
    """供应商凭据的加密存取。

    复用插件密钥的同一套加密服务，但以固定逻辑身份参与密钥派生，
    因此供应商凭据与任何插件密钥都不共享派生上下文。
    """

    #: 加密服务要求的逻辑实例标识；供应商不属于插件，使用固定值。
    LOGICAL_INSTANCE_ID = "host:llm-provider"

    @classmethod
    def _service(cls):
        from src.apps.plugin.core.secrets import get_secret_service

        return get_secret_service()

    @classmethod
    def store(cls, provider_key: str, plaintext: str, *, actor_id: int | None = None) -> LLMProviderSecret:
        """加密保存（或轮换）供应商标识对应的凭据。

        Parameters
        ----------
        provider_key:
            供应商标识，作为凭据的稳定主键。
        plaintext:
            明文密钥；只在此处短暂存在。
        actor_id:
            操作人，用于审计归属。

        Returns
        -------
        LLMProviderSecret
            已保存的凭据行（只含加密值，不含明文）。

        Raises
        ------
        ProviderValidationError
            明文为空或过长时抛出。
        """
        value = str(plaintext or "").strip()
        if not value:
            raise ProviderValidationError("API 密钥不能为空")
        if len(value) > 8192:
            raise ProviderValidationError("API 密钥过长")

        service = cls._service()
        prepared = service.prepare_value(
            cls.LOGICAL_INSTANCE_ID,
            CREDENTIAL_NAMESPACE,
            provider_key,
            value,
        )
        with transaction.atomic():
            row = (
                LLMProviderSecret.objects.select_for_update()
                .filter(provider_key=provider_key)
                .first()
            )
            if row is None:
                row = LLMProviderSecret(
                    provider_key=provider_key,
                    created_by_id=actor_id,
                )
            row.encrypted_value = prepared.encrypted_value
            row.key_version = int(prepared.key_version or 0)
            row.value_fingerprint = prepared.value_fingerprint
            row.updated_by_id = actor_id
            row.save()
        return row

    @classmethod
    def resolve(cls, provider_key: str) -> str:
        """解密读取凭据明文。

        Parameters
        ----------
        provider_key:
            供应商标识。

        Returns
        -------
        str
            凭据明文；未配置时返回空串。调用方负责不落日志。
        """
        row = LLMProviderSecret.objects.filter(provider_key=provider_key).first()
        if row is None:
            return ""
        service = cls._service()
        try:
            return str(service.decrypt(row.encrypted_value, int(row.key_version or 0)) or "")
        except Exception:
            # 密钥轮换或数据损坏时按「不可用」处理，由调用方给出可执行提示。
            from src.util.logger import Log

            Log.warning(f"LLM 供应商 {provider_key} 的凭据解密失败，疑似密钥轮换或数据损坏")
            return ""

    @classmethod
    def delete(cls, provider_key: str) -> bool:
        """删除供应商凭据。

        Parameters
        ----------
        provider_key:
            供应商标识。

        Returns
        -------
        bool
            是否确实删除了一条记录。
        """
        deleted, _ = LLMProviderSecret.objects.filter(provider_key=provider_key).delete()
        return bool(deleted)


class LLMProviderRepository:
    """供应商数据访问。

    所有写方法都不自行开启跨聚合事务；调用方需在事务边界内调用，以便
    「凭据写入 + 配置写入」作为一个整体生效或回滚。
    """

    @staticmethod
    def list_all() -> list[LLMProvider]:
        """列出全部供应商（含停用），按 id 升序。"""
        return list(LLMProvider.objects.all().order_by("id"))

    @staticmethod
    def list_enabled() -> list[LLMProvider]:
        """列出已启用的供应商。"""
        return list(LLMProvider.objects.filter(enabled=True).order_by("id"))

    @staticmethod
    def get(provider_key: str) -> LLMProvider | None:
        """按标识取供应商，不带启用过滤。"""
        key = str(provider_key or "").strip()
        if not key:
            return None
        return LLMProvider.objects.filter(provider_key=key).first()

    @staticmethod
    def get_default() -> LLMProvider | None:
        """取默认供应商；未显式标记默认时回落为第一个启用项。"""
        explicit = LLMProvider.objects.filter(is_default=True, enabled=True).order_by("id").first()
        if explicit is not None:
            return explicit
        return LLMProvider.objects.filter(enabled=True).order_by("id").first()

    @staticmethod
    def create(
        *,
        provider_key: str,
        display_name: str,
        connector_id: str,
        base_url: str,
        is_default: bool,
        enabled: bool,
        models: Iterable[ValidatedModelEntry],
        secret_key: str,
        idempotency_key: str | None = None,
        limits: Mapping[str, object] | None = None,
    ) -> LLMProvider:
        """创建供应商。

        Parameters
        ----------
        provider_key:
            已校验的标识。
        secret_key:
            凭据行的关联键；空串表示尚未配置凭据。

        Returns
        -------
        LLMProvider
            新建的供应商。
        """
        provider = LLMProvider(
            provider_key=provider_key,
            display_name=str(display_name or "").strip()[:200],
            connector_id=str(connector_id or "").strip(),
            base_url=str(base_url or "").strip(),
            secret_key=str(secret_key or ""),
            is_default=bool(is_default),
            enabled=bool(enabled),
            model_catalog=[entry.as_dict() for entry in models],
            limits=dict(limits or {}),
            idempotency_key=idempotency_key,
        )
        provider.save()
        return provider

    @staticmethod
    def update(provider: LLMProvider, *, fields: Mapping[str, object]) -> LLMProvider:
        """按字段集合更新供应商并递增版本。

        Parameters
        ----------
        provider:
            待更新实例（调用方已在事务内持有）。
        fields:
            只包含需要变更的字段。

        Returns
        -------
        LLMProvider
            更新后的实例。
        """
        for name, value in fields.items():
            setattr(provider, name, value)
        provider.touch_version()
        provider.save()
        return provider

    @staticmethod
    def clear_other_defaults(provider: LLMProvider) -> int:
        """把其它供应商的默认标记清除，保证只有一个默认。

        Returns
        -------
        int
            被清除的行数。
        """
        return LLMProvider.objects.filter(is_default=True).exclude(pk=provider.pk).update(is_default=False)

    @staticmethod
    def delete(provider: LLMProvider) -> None:
        """删除供应商，并连带清理其凭据。"""
        LLMProviderCredentialService.delete(provider.provider_key)
        provider.delete()

    @staticmethod
    def resolve_default_model(provider: LLMProvider, requested_model: str) -> tuple[str, dict]:
        """解析本次请求实际使用的模型。

        Parameters
        ----------
        provider:
            目标供应商。
        requested_model:
            调用方显式指定的模型名；为空表示用目录首个启用项。

        Returns
        -------
        tuple[str, dict]
            ``(模型名, 目录条目)``；目录未声明时条目为空 dict。

        Raises
        ------
        ProviderValidationError
            显式指定的模型不存在或已停用时抛出。
        """
        wanted = str(requested_model or "").strip()
        if wanted:
            entry = provider.model_entry(wanted)
            if entry is None:
                if provider.model_catalog:
                    raise ProviderValidationError("所选模型不存在，请重新选择")
                # 目录为空时允许直接用任意模型名（兼容只填默认模型的简单配置）。
                return wanted, {}
            if not entry.get("enabled", True):
                raise ProviderValidationError("所选模型已停用，请重新选择模型")
            return wanted, entry

        name = provider.default_model_name()
        if name:
            return name, provider.model_entry(name) or {}
        raise ProviderValidationError("该供应商下没有已启用的模型，请先在模型目录中添加")


def provider_secret_available(provider: LLMProvider) -> bool:
    """判断供应商凭据是否可解密读取。

    只用于给出「未配置/不可解密」的可执行提示，不做任何明文回显。

    Parameters
    ----------
    provider:
        供应商。

    Returns
    -------
    bool
        凭据可用时为 True。
    """
    if not provider.secret_key:
        return False
    return bool(LLMProviderCredentialService.resolve(provider.provider_key))


__all__ = [
    "CREDENTIAL_NAMESPACE",
    "INPUT_TYPES",
    "LLMProviderCredentialService",
    "LLMProviderRepository",
    "MODEL_ENTRY_FIELDS",
    "PROVIDER_KEY_PATTERN",
    "ProviderValidationError",
    "ValidatedModelEntry",
    "provider_secret_available",
    "validate_base_url",
    "validate_models",
    "validate_provider_key",
]