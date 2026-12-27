"""显式声明重试行为的 Worker 任务异常。"""


class RetryableTaskError(RuntimeError):
    """将当前尝试标记为可重试的任务失败异常。

    在任务处理器中抛出此异常可在失败当前尝试的同时允许重试；
    ``retry_after`` 可选指定下次重试前的等待秒数。
    """

    def __init__(self, message: str, retry_after: int | None = None) -> None:
        """使用失败说明 ``message`` 与可选重试延迟 ``retry_after`` 初始化异常。

        Args:
            message: 可读的任务失败说明。
            retry_after: 可选的重试前等待秒数；默认为 ``None``。
        """
        super().__init__(message)
        self.retry_after = retry_after
