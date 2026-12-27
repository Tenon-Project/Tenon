"""插件通过宿主创建受控源码归档的通用端口。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol


@dataclass(frozen=True)
class GitSourceArchiveRequest:
    """创建 Git 源码归档所需的最小不可变请求。"""

    plugin_id: str
    object_prefix: str
    repository_url: str
    ref: str
    egress: str = ''
    credential_namespace: str = ''
    credential_key: str = ''

    def __post_init__(self) -> None:
        """校验必填字段，凭据命名空间与 key 必须成对提供。"""
        if not isinstance(self.plugin_id, str) or not self.plugin_id.strip():
            raise ValueError('plugin_id 必填')
        if not isinstance(self.object_prefix, str) or not self.object_prefix.strip():
            raise ValueError('object_prefix 必填')
        if not isinstance(self.repository_url, str) or not self.repository_url.strip():
            raise ValueError('repository_url 必填')
        if not isinstance(self.ref, str) or not self.ref.strip():
            raise ValueError('ref 必填')
        if type(self.egress) is not str or not self.egress.strip():
            raise ValueError('egress 必填')
        if bool(self.credential_namespace) != bool(self.credential_key):
            raise ValueError('credential_namespace 与 credential_key 必须同时提供')


@dataclass(frozen=True)
class SourceArchiveResult:
    """宿主完成源码归档后返回的不可变元数据。"""

    object_key: str
    commit_sha: str
    content_hash: str
    size_bytes: int
    commit_subject: str = ''
    commit_author: str = ''
    committed_at: str = ''

    def __post_init__(self) -> None:
        """校验归档元数据：哈希、大小、提交摘要与控制字符、时区。"""
        if not isinstance(self.object_key, str) or not self.object_key.strip():
            raise ValueError('object_key 必填')
        if not isinstance(self.commit_sha, str) or not self.commit_sha.strip():
            raise ValueError('commit_sha 必填')
        if not isinstance(self.content_hash, str) or len(self.content_hash) != 64:
            raise ValueError('content_hash 必须是 SHA-256')
        if not isinstance(self.size_bytes, int) or self.size_bytes < 1:
            raise ValueError('size_bytes 必须为正整数')
        for value, limit in ((self.commit_subject, 1000), (self.commit_author, 255)):
            if not isinstance(value, str) or len(value) > limit or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value):
                raise ValueError('提交摘要格式非法')
        if type(self.committed_at) is not str:
            raise ValueError('提交时间格式非法')
        if self.committed_at:
            timestamp = datetime.fromisoformat(self.committed_at)
            if timestamp.tzinfo is None:
                raise ValueError('提交时间必须包含时区')


class SourceArchivePort(Protocol):
    """宿主提供的受控源码归档能力。"""

    def create_git_archive(self, request: GitSourceArchiveRequest) -> SourceArchiveResult:
        """克隆固定 Git ref、归档并写入调用插件的对象存储命名空间。"""
        ...


__all__ = [
    'GitSourceArchiveRequest',
    'SourceArchivePort',
    'SourceArchiveResult',
]
