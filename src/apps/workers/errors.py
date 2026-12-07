"""Worker task failures with explicit retry behavior."""


class RetryableTaskError(RuntimeError):
    def __init__(self, message: str, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after
