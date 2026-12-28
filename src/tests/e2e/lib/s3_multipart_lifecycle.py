#!/usr/bin/env python3
"""仅用标准库演练可观测的 S3 分片上传生命周期（初始化、传片、中止、列表核验）。"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import quote, urlsplit
from xml.etree import ElementTree


class S3LifecycleError(RuntimeError):
    """S3 存储后端未提供预期的 S3 生命周期行为时抛出。"""


class S3Client:
    """最小 S3 客户端：手写 AWS4-HMAC-SHA256 签名，只覆盖分片生命周期所需操作。"""

    def __init__(self, endpoint: str, access_key: str, secret_key: str, bucket: str) -> None:
        """校验端点与凭据并保存连接参数。

        Args:
            endpoint: S3 服务端点（绝对 HTTP(S) URL，不含路径/查询/凭据）。
            access_key: 访问密钥。
            secret_key: 私有密钥。
            bucket: 目标桶名。

        Raises:
            S3LifecycleError: 端点或凭据不合法。
        """
        parsed = urlsplit(endpoint)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise S3LifecycleError("endpoint must be an absolute HTTP(S) URL")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment or parsed.username or parsed.password:
            raise S3LifecycleError("endpoint must not include a path, query, fragment, or credentials")
        if not access_key or not secret_key or not bucket:
            raise S3LifecycleError("access key, secret key, and bucket are required")

        self._scheme = parsed.scheme
        self._hostname = parsed.hostname
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._host_header = parsed.netloc
        self._access_key = access_key
        self._secret_key = secret_key
        self._bucket = bucket

    def initiate(self, key: str) -> str:
        """发起分片上传并返回 UploadId。"""
        _, body = self._request("POST", key, (("uploads", ""),), b"", expected={200})
        root = self._parse_xml(body, "initiate multipart upload")
        upload_id = self._find_text(root, "UploadId")
        if not upload_id:
            raise S3LifecycleError("initiate multipart upload did not return an upload id")
        return upload_id

    def upload_part(self, key: str, upload_id: str, part: bytes) -> None:
        """上传第 1 个分片并校验响应携带 ETag。"""
        headers, _ = self._request(
            "PUT",
            key,
            (("partNumber", "1"), ("uploadId", upload_id)),
            part,
            expected={200},
        )
        if not headers.get("etag"):
            raise S3LifecycleError("multipart part upload did not return an ETag")

    def abort(self, key: str, upload_id: str, *, tolerate_missing: bool = False) -> None:
        """中止分片上传；tolerate_missing 为真时允许已不存在（404）。"""
        expected = {204, 404} if tolerate_missing else {204}
        self._request("DELETE", key, (("uploadId", upload_id),), b"", expected=expected)

    def assert_not_readable(self, key: str) -> None:
        """断言对象不可读（GET 必须返回 404）。"""
        self._request("GET", key, (), b"", expected={404})

    def list_upload_ids(self, key: str) -> set[str]:
        """按前缀列出未完成的分片上传 UploadId 集合。"""
        _, body = self._request(
            "GET",
            "",
            (("uploads", ""), ("prefix", key)),
            b"",
            expected={200},
        )
        root = self._parse_xml(body, "list multipart uploads")
        return {
            element.text
            for element in root.iter()
            if self._local_name(element.tag) == "UploadId" and element.text
        }

    def _request(
        self,
        method: str,
        key: str,
        query: Iterable[tuple[str, str]],
        body: bytes,
        *,
        expected: set[int],
    ) -> tuple[dict[str, str], bytes]:
        """构造 AWS4 签名请求并发送；响应码不在 expected 集合内则抛错。"""
        request_time = datetime.now(timezone.utc)
        amz_date = request_time.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = request_time.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(body).hexdigest()
        canonical_uri = self._canonical_uri(key)
        canonical_query = self._canonical_query(query)
        headers = {
            "host": self._host_header,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        canonical_headers = "".join(
            f"{name}:{' '.join(value.strip().split())}\n"
            for name, value in sorted(headers.items())
        )
        signed_headers = ";".join(sorted(headers))
        canonical_request = "\n".join(
            (method, canonical_uri, canonical_query, canonical_headers, signed_headers, payload_hash)
        )
        credential_scope = f"{date_stamp}/us-east-1/s3/aws4_request"
        string_to_sign = "\n".join(
            (
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            )
        )
        signature = hmac.new(
            self._signing_key(date_stamp), string_to_sign.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        headers["authorization"] = (
            "AWS4-HMAC-SHA256 "
            f"Credential={self._access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        target = canonical_uri if not canonical_query else f"{canonical_uri}?{canonical_query}"
        connection_type = http.client.HTTPSConnection if self._scheme == "https" else http.client.HTTPConnection
        connection = connection_type(self._hostname, self._port, timeout=30)
        try:
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            response_body = response.read()
            response_headers = {name.lower(): value for name, value in response.getheaders()}
        finally:
            connection.close()
        if response.status not in expected:
            raise S3LifecycleError(
                f"S3 {method} for test object returned HTTP {response.status}; expected {sorted(expected)}"
            )
        return response_headers, response_body

    def _canonical_uri(self, key: str) -> str:
        """按 S3 规范生成规范化 URI（保留 /-_.~ 不编码）。"""
        path = f"/{self._bucket}" if not key else f"/{self._bucket}/{key}"
        return quote(path, safe="/-_.~")

    @staticmethod
    def _canonical_query(query: Iterable[tuple[str, str]]) -> str:
        """按 S3 规范生成排序后的规范化查询串。"""
        encoded = sorted(
            (quote(name, safe="-_.~"), quote(value, safe="-_.~")) for name, value in query
        )
        return "&".join(f"{name}={value}" for name, value in encoded)

    def _signing_key(self, date_stamp: str) -> bytes:
        """派生 AWS4 签名密钥（日期 → 区域 → 服务 → 请求四层 HMAC）。"""
        date_key = hmac.new(("AWS4" + self._secret_key).encode("utf-8"), date_stamp.encode("utf-8"), hashlib.sha256).digest()
        region_key = hmac.new(date_key, b"us-east-1", hashlib.sha256).digest()
        service_key = hmac.new(region_key, b"s3", hashlib.sha256).digest()
        return hmac.new(service_key, b"aws4_request", hashlib.sha256).digest()

    @staticmethod
    def _parse_xml(body: bytes, operation: str) -> ElementTree.Element:
        """解析响应 XML；非法 XML 包装为 S3LifecycleError。"""
        try:
            return ElementTree.fromstring(body)
        except ElementTree.ParseError as error:
            raise S3LifecycleError(f"{operation} did not return valid XML") from error

    @classmethod
    def _find_text(cls, root: ElementTree.Element, name: str) -> str | None:
        """在 XML 树中按本地名查找首个匹配元素的文本。"""
        for element in root.iter():
            if cls._local_name(element.tag) == name:
                return element.text
        return None

    @staticmethod
    def _local_name(tag: str) -> str:
        """剥离命名空间前缀，取标签的本地名。"""
        return tag.rsplit("}", 1)[-1]


def _read_secret(path: str) -> str:
    """从文件读取密钥并去除首尾空白；空文件视为错误。"""
    value = Path(path).read_text(encoding="utf-8").strip()
    if not value:
        raise S3LifecycleError(f"secret file is empty: {path}")
    return value


def _parse_arguments() -> argparse.Namespace:
    """解析命令行参数（端点、密钥文件、桶、对象键与分片文件）。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--access-key-file", required=True)
    parser.add_argument("--secret-key-file", required=True)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--part-file", required=True)
    return parser.parse_args()


def main() -> int:
    """执行完整分片生命周期演练：发起、传片、不可读断言、中止与终态核验。"""
    arguments = _parse_arguments()
    if not arguments.key.startswith("packages/"):
        raise S3LifecycleError("test multipart key must remain below packages/")
    part = Path(arguments.part_file).read_bytes()
    if not part:
        raise S3LifecycleError("multipart part must not be empty")

    client = S3Client(
        arguments.endpoint,
        _read_secret(arguments.access_key_file),
        _read_secret(arguments.secret_key_file),
        arguments.bucket,
    )
    upload_id: str | None = None
    aborted = False
    try:
        upload_id = client.initiate(arguments.key)
        client.upload_part(arguments.key, upload_id, part)
        client.assert_not_readable(arguments.key)
        if upload_id not in client.list_upload_ids(arguments.key):
            raise S3LifecycleError("incomplete multipart upload was not listed before abort")
        client.abort(arguments.key, upload_id)
        aborted = True
        if upload_id in client.list_upload_ids(arguments.key):
            raise S3LifecycleError("multipart upload remained listed after abort")
        client.assert_not_readable(arguments.key)
    finally:
        if upload_id and not aborted:
            try:
                client.abort(arguments.key, upload_id, tolerate_missing=True)
            except S3LifecycleError:
                pass

    print(f"S3 multipart lifecycle verified for s3://{arguments.bucket}/{arguments.key}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except S3LifecycleError as error:
        print(f"S3 multipart lifecycle failed: {error}", file=sys.stderr)
        raise SystemExit(1)
