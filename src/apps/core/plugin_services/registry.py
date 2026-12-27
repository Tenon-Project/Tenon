"""系统服务的显式冻结注册表。"""

from __future__ import annotations

from src.apps.core.plugin_services.contracts import SystemOperationSpec, SystemServiceSpec


class SystemServiceRegistry:
    """系统服务与操作的显式冻结索引；构造时查重，重复声明即失败。"""

    def __init__(self, services: tuple[SystemServiceSpec, ...]):
        """构建注册表并校验服务与操作不重复。

        Args:
            services: 系统服务规格元组。

        Raises:
            TypeError: 注册项不是 SystemServiceSpec。
            ValueError: 服务名或服务操作重复。
        """
        self._services: dict[str, SystemServiceSpec] = {}
        self._operations: dict[tuple[str, str], SystemOperationSpec] = {}
        for service in tuple(services):
            if not isinstance(service, SystemServiceSpec):
                raise TypeError("系统服务注册项必须是 SystemServiceSpec")
            if service.name in self._services:
                raise ValueError(f"系统服务重复: {service.name}")
            self._services[service.name] = service
            for operation in service.operations:
                key = (service.name, operation.name)
                if key in self._operations:
                    raise ValueError(f"系统服务操作重复: {service.name}.{operation.name}")
                self._operations[key] = operation

    @property
    def services(self) -> tuple[SystemServiceSpec, ...]:
        """返回已注册的全部系统服务规格。"""
        return tuple(self._services.values())

    def get(self, service: str, operation: str) -> SystemOperationSpec | None:
        """按服务名与操作名查找操作规格；未注册时返回 None。"""
        return self._operations.get((str(service), str(operation)))
