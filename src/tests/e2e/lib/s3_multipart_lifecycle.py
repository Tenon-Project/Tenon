#!/usr/bin/env python3
"""Exercise the observable S3 multipart lifecycle using only standard library code."""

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
    """Raised when the S3 storage backend does not provide the expected S3 lifecycle behavior."""


class S3Client:
    def __init__(self, endpoint: str, access_key: str, secret_key: str, bucket: str) -> None:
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
        _, body = self._request("POST", key, (("uploads", ""),), b"", expected={200})
        root = self._parse_xml(body, "initiate multipart upload")
        upload_id = self._find_text(root, "UploadId")
        if not upload_id:
            raise S3LifecycleError("initiate multipart upload did not return an upload id")
        return upload_id

    def upload_part(self, key: str, upload_id: str, part: bytes) -> None:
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
        expected = {204, 404} if tolerate_missing else {204}
        self._request("DELETE", key, (("uploadId", upload_id),), b"", expected=expected)

    def assert_not_readable(self, key: str) -> None:
        self._request("GET", key, (), b"", expected={404})

    def list_upload_ids(self, key: str) -> set[str]:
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
        path = f"/{self._bucket}" if not key else f"/{self._bucket}/{key}"
        return quote(path, safe="/-_.~")

    @staticmethod
    def _canonical_query(query: Iterable[tuple[str, str]]) -> str:
        encoded = sorted(
            (quote(name, safe="-_.~"), quote(value, safe="-_.~")) for name, value in query
        )
        return "&".join(f"{name}={value}" for name, value in encoded)

    def _signing_key(self, date_stamp: str) -> bytes:
        date_key = hmac.new(("AWS4" + self._secret_key).encode("utf-8"), date_stamp.encode("utf-8"), hashlib.sha256).digest()
        region_key = hmac.new(date_key, b"us-east-1", hashlib.sha256).digest()
        service_key = hmac.new(region_key, b"s3", hashlib.sha256).digest()
        return hmac.new(service_key, b"aws4_request", hashlib.sha256).digest()

    @staticmethod
    def _parse_xml(body: bytes, operation: str) -> ElementTree.Element:
        try:
            return ElementTree.fromstring(body)
        except ElementTree.ParseError as error:
            raise S3LifecycleError(f"{operation} did not return valid XML") from error

    @classmethod
    def _find_text(cls, root: ElementTree.Element, name: str) -> str | None:
        for element in root.iter():
            if cls._local_name(element.tag) == name:
                return element.text
        return None

    @staticmethod
    def _local_name(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]


def _read_secret(path: str) -> str:
    value = Path(path).read_text(encoding="utf-8").strip()
    if not value:
        raise S3LifecycleError(f"secret file is empty: {path}")
    return value


def _parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--access-key-file", required=True)
    parser.add_argument("--secret-key-file", required=True)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--part-file", required=True)
    return parser.parse_args()


def main() -> int:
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
