"""宿主侧并行传输 Port 契约。

该 Port 暴露给沙箱插件，用于在不开放 ``threading`` / ``subprocess`` /
``socket`` 的前提下完成大文件并行下载、断点续传、自动重试与完整性校验。
契约与 :mod:`src.plugin_sdk.transfer` 共享同一组数据类型，避免两侧漂移。
"""

from src.plugin_sdk.transfer import (
    TransferOutcome,
    TransferPort,
    TransferRequest,
    TransferResult,
    TransferSource,
)


__all__ = [
    "TransferOutcome",
    "TransferPort",
    "TransferRequest",
    "TransferResult",
    "TransferSource",
]
