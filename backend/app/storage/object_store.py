"""Segmented object storage enforcing quarantine/ -> immutable approved/ promotion.

Provides an S3/R2/MinIO-compatible boto3 adapter and a symlink-safe local filesystem adapter
for deterministic offline testing.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, Protocol
from uuid import UUID

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError

from backend.app.config import DEFAULT_MAX_PDF_SIZE_BYTES
from backend.app.db.session import parse_owner_uuid
from backend.app.security.validation import sanitize_filename

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_APPROVED_KEY_RE = re.compile(r"^approved/([0-9a-fA-F-]{36})/([0-9a-f]{64})\.pdf$")
_CHUNK_SIZE = 65536


class ObjectStorageError(RuntimeError):
    """Base error for segmented object storage operations."""


class StoragePathError(ValueError):
    """Raised when a storage key violates prefix, scope, or traversal invariants."""


class StorageObjectNotFoundError(ObjectStorageError):
    """Raised when a requested quarantine/approved object does not exist."""


class StorageIntegrityError(ObjectStorageError):
    """Raised when SHA-256 verification fails or an immutable object would be altered."""


# Public alias matching P0.2 contract ("aborts with IntegrityError").
IntegrityError = StorageIntegrityError


def _validate_sha256_hex(content_hash: str) -> str:
    if not isinstance(content_hash, str) or not _SHA256_HEX_RE.match(content_hash):
        raise StoragePathError("content_hash must be a 64-character lowercase SHA-256 hex digest")
    return content_hash


def build_quarantine_key(
    scope_id: UUID | str,
    document_version_id: UUID | str,
    object_name: str,
) -> str:
    """Build canonical key `quarantine/{scope_id}/{document_version_id}/{object_name}`."""
    scope_uuid = parse_owner_uuid(scope_id, field_name="scope_id")
    version_uuid = parse_owner_uuid(document_version_id, field_name="document_version_id")
    safe_name = sanitize_filename(object_name)
    return f"quarantine/{scope_uuid}/{version_uuid}/{safe_name}"


def build_approved_key(document_version_id: UUID | str, content_hash: str) -> str:
    """Build immutable key `approved/{document_version_id}/{content_hash}.pdf`."""
    version_uuid = parse_owner_uuid(document_version_id, field_name="document_version_id")
    digest = _validate_sha256_hex(content_hash)
    return f"approved/{version_uuid}/{digest}.pdf"


def validate_quarantine_key(
    scope_id: UUID | str,
    document_version_id: UUID | str,
    quarantine_key: str,
) -> str:
    """Ensure quarantine_key matches the exact caller (scope_id, document_version_id) prefix."""
    if not isinstance(quarantine_key, str) or not quarantine_key:
        raise StoragePathError("quarantine_key must be a non-empty string")
    if "\x00" in quarantine_key or "\\" in quarantine_key:
        raise StoragePathError("quarantine_key contains forbidden characters")
    if quarantine_key != quarantine_key.strip():
        raise StoragePathError("quarantine_key must not have leading/trailing whitespace")

    scope_uuid = parse_owner_uuid(scope_id, field_name="scope_id")
    version_uuid = parse_owner_uuid(document_version_id, field_name="document_version_id")
    prefix = f"quarantine/{scope_uuid}/{version_uuid}/"
    if not quarantine_key.startswith(prefix):
        raise StoragePathError(
            "quarantine_key does not match expected quarantine/{scope_id}/{document_version_id}/ prefix"
        )
    leaf = quarantine_key[len(prefix) :]
    if "/" in leaf or leaf in {"", ".", ".."}:
        raise StoragePathError("quarantine_key object_name must be a single safe segment")
    if sanitize_filename(leaf) != leaf:
        raise StoragePathError("quarantine_key object_name is not canonically sanitized")
    return quarantine_key


def validate_approved_key(approved_key: str) -> str:
    """Validate canonical `approved/{document_version_id}/{content_hash}.pdf` key."""
    if not isinstance(approved_key, str) or not approved_key:
        raise StoragePathError("approved_key must be a non-empty string")
    match = _APPROVED_KEY_RE.match(approved_key)
    if match is None:
        raise StoragePathError("approved_key does not match approved/{uuid}/{sha256}.pdf")
    version_uuid = parse_owner_uuid(match.group(1), field_name="document_version_id")
    digest = match.group(2)
    canonical = f"approved/{version_uuid}/{digest}.pdf"
    if approved_key != canonical:
        raise StoragePathError("approved_key UUID must be canonical lowercase")
    return approved_key


def _validate_any_storage_key(key: str) -> str:
    if not isinstance(key, str) or not key:
        raise StoragePathError("storage key must be a non-empty string")
    if "\x00" in key or "\\" in key or key != key.strip():
        raise StoragePathError("storage key contains forbidden characters")
    if key.startswith("approved/"):
        return validate_approved_key(key)
    if key.startswith("quarantine/"):
        parts = key.split("/")
        if len(parts) != 4:
            raise StoragePathError(
                "quarantine key must match quarantine/{scope_id}/{document_version_id}/{object_name}"
            )
        return validate_quarantine_key(parts[1], parts[2], key)
    raise StoragePathError("storage key must reside under quarantine/ or approved/")


def _stream_hash_and_copy(
    read_chunks: Any,
    dest: BinaryIO | None,
    *,
    max_bytes: int,
) -> tuple[str, int]:
    hasher = hashlib.sha256()
    total = 0
    for chunk in read_chunks:
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise StorageIntegrityError(
                f"Object size exceeds maximum allowed {max_bytes} bytes"
            )
        hasher.update(chunk)
        if dest is not None:
            dest.write(chunk)
    return hasher.hexdigest(), total


class ObjectStore(Protocol):
    """Minimal segmented object store contract (quarantine/ write + immutable promotion)."""

    def put_quarantine(
        self,
        scope_id: UUID | str,
        document_version_id: UUID | str,
        object_name: str,
        data: bytes,
    ) -> str: ...

    def exists(self, key: str) -> bool: ...

    def read_bytes(self, key: str) -> bytes: ...

    def verify_hash(self, key: str, expected_content_hash: str) -> bool: ...

    def promote_to_approved(
        self,
        scope_id: UUID | str,
        document_version_id: UUID | str,
        quarantine_key: str,
        expected_content_hash: str,
    ) -> str: ...


class LocalFilesystemObjectStore:
    """Symlink-safe local filesystem adapter enforcing immutable no-clobber approved/ copies."""

    def __init__(
        self,
        root_dir: Path | str,
        *,
        max_object_bytes: int = DEFAULT_MAX_PDF_SIZE_BYTES,
    ) -> None:
        if max_object_bytes < 1:
            raise ValueError("max_object_bytes must be >= 1")
        self._root = Path(root_dir).resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        self._max_object_bytes = max_object_bytes

    def _safe_path(self, key: str) -> Path:
        canonical_key = _validate_any_storage_key(key)
        parts = PurePosixPath(canonical_key).parts
        current = self._root
        for part in parts:
            if part in {"", ".", ".."}:
                raise StoragePathError("Path traversal segment rejected")
            current = current / part
            if current.is_symlink():
                raise StoragePathError("Symlink path components are forbidden in object store")
        resolved = current.resolve()
        if not resolved.is_relative_to(self._root):
            raise StoragePathError("Resolved storage path escapes object store root")
        return resolved

    def _open_read_nofollow(self, path: Path) -> BinaryIO:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except FileNotFoundError as exc:
            raise StorageObjectNotFoundError("Requested storage object does not exist") from exc
        except OSError as exc:
            raise StoragePathError("Unable to open storage object safely") from exc
        return os.fdopen(fd, "rb")

    def _iter_file_chunks(self, fh: BinaryIO) -> Any:
        while True:
            chunk = fh.read(_CHUNK_SIZE)
            if not chunk:
                break
            yield chunk

    def _compute_file_sha256(self, path: Path) -> str:
        with self._open_read_nofollow(path) as fh:
            digest, _ = _stream_hash_and_copy(
                self._iter_file_chunks(fh),
                None,
                max_bytes=self._max_object_bytes,
            )
        return digest

    def put_quarantine(
        self,
        scope_id: UUID | str,
        document_version_id: UUID | str,
        object_name: str,
        data: bytes,
    ) -> str:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        raw = bytes(data)
        if len(raw) > self._max_object_bytes:
            raise StorageIntegrityError(
                f"Object size {len(raw)} exceeds limit {self._max_object_bytes} bytes"
            )
        key = build_quarantine_key(scope_id, document_version_id, object_name)
        target = self._safe_path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        # Re-check parent chain has no symlinks after mkdir.
        target = self._safe_path(key)

        tmp_name: str | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
                tmp_name = tmp.name
                tmp.write(raw)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, target)
            tmp_name = None
        finally:
            if tmp_name is not None and os.path.exists(tmp_name):
                os.unlink(tmp_name)
        return key

    def exists(self, key: str) -> bool:
        target = self._safe_path(key)
        return target.is_file()

    def read_bytes(self, key: str) -> bytes:
        target = self._safe_path(key)
        with self._open_read_nofollow(target) as fh:
            data = fh.read(self._max_object_bytes + 1)
        if len(data) > self._max_object_bytes:
            raise StorageIntegrityError(
                f"Object size exceeds limit {self._max_object_bytes} bytes"
            )
        return data

    def verify_hash(self, key: str, expected_content_hash: str) -> bool:
        expected = _validate_sha256_hex(expected_content_hash)
        target = self._safe_path(key)
        return self._compute_file_sha256(target) == expected

    def promote_to_approved(
        self,
        scope_id: UUID | str,
        document_version_id: UUID | str,
        quarantine_key: str,
        expected_content_hash: str,
    ) -> str:
        safe_qkey = validate_quarantine_key(scope_id, document_version_id, quarantine_key)
        expected = _validate_sha256_hex(expected_content_hash)
        approved_key = build_approved_key(document_version_id, expected)

        source_path = self._safe_path(safe_qkey)
        target_path = self._safe_path(approved_key)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path = self._safe_path(approved_key)

        tmp_name: str | None = None
        try:
            # Read quarantine object once into verified temp file (eliminates copy TOCTOU).
            with self._open_read_nofollow(source_path) as src:
                with tempfile.NamedTemporaryFile(dir=target_path.parent, delete=False) as tmp:
                    tmp_name = tmp.name
                    actual_hash, _ = _stream_hash_and_copy(
                        self._iter_file_chunks(src),
                        tmp,
                        max_bytes=self._max_object_bytes,
                    )
                    if actual_hash != expected:
                        raise StorageIntegrityError(
                            f"Quarantine SHA-256 mismatch: expected={expected} actual={actual_hash}"
                        )
                    tmp.flush()
                    os.fsync(tmp.fileno())

            # Atomic no-clobber link ensures an existing approved/ object is never overwritten.
            try:
                os.link(tmp_name, target_path)
            except FileExistsError:
                existing_hash = self._compute_file_sha256(target_path)
                if existing_hash != expected:
                    raise StorageIntegrityError(
                        "Existing approved object hash does not match expected content_hash"
                    )
            else:
                os.chmod(target_path, 0o444)
        finally:
            if tmp_name is not None and os.path.exists(tmp_name):
                os.unlink(tmp_name)

        return approved_key


class S3ObjectStore:
    """S3 / Cloudflare R2 / MinIO adapter using boto3 with streaming SHA-256 verification."""

    def __init__(
        self,
        *,
        bucket: str,
        client: Any | None = None,
        endpoint_url: str | None = None,
        region_name: str = "auto",
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        max_object_bytes: int = DEFAULT_MAX_PDF_SIZE_BYTES,
    ) -> None:
        if not isinstance(bucket, str) or not bucket.strip():
            raise ValueError("bucket must be a non-empty string")
        if max_object_bytes < 1:
            raise ValueError("max_object_bytes must be >= 1")
        self._bucket = bucket.strip()
        self._max_object_bytes = max_object_bytes
        if client is not None:
            self._client = client
        else:
            kwargs: dict[str, Any] = {
                "region_name": region_name,
                "config": BotoConfig(signature_version="s3v4", retries={"max_attempts": 2}),
            }
            if endpoint_url:
                kwargs["endpoint_url"] = endpoint_url
            if access_key_id:
                kwargs["aws_access_key_id"] = access_key_id
            if secret_access_key:
                kwargs["aws_secret_access_key"] = secret_access_key
            self._client = boto3.client("s3", **kwargs)

    @staticmethod
    def _is_not_found(exc: ClientError) -> bool:
        error = exc.response.get("Error", {})
        code = str(error.get("Code", ""))
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return code in {"NoSuchKey", "404", "NotFound"} or status == 404

    @staticmethod
    def _is_precondition_failed(exc: ClientError) -> bool:
        error = exc.response.get("Error", {})
        code = str(error.get("Code", ""))
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return code in {"PreconditionFailed", "412"} or status == 412

    def _compute_s3_object_sha256(self, key: str) -> str:
        try:
            resp = self._client.get_object(Bucket=self._bucket, Key=key)
        except ClientError as exc:
            if self._is_not_found(exc):
                raise StorageObjectNotFoundError("Requested storage object does not exist") from exc
            raise
        body = resp["Body"]
        try:
            digest, _ = _stream_hash_and_copy(
                body.iter_chunks(chunk_size=_CHUNK_SIZE),
                None,
                max_bytes=self._max_object_bytes,
            )
        finally:
            body.close()
        return digest

    def put_quarantine(
        self,
        scope_id: UUID | str,
        document_version_id: UUID | str,
        object_name: str,
        data: bytes,
    ) -> str:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        raw = bytes(data)
        if len(raw) > self._max_object_bytes:
            raise StorageIntegrityError(
                f"Object size {len(raw)} exceeds limit {self._max_object_bytes} bytes"
            )
        key = build_quarantine_key(scope_id, document_version_id, object_name)
        self._client.put_object(
            Bucket=self._bucket,
            Key=key,
            Body=raw,
            ContentType="application/pdf",
        )
        return key

    def exists(self, key: str) -> bool:
        safe_key = _validate_any_storage_key(key)
        try:
            self._client.head_object(Bucket=self._bucket, Key=safe_key)
            return True
        except ClientError as exc:
            if self._is_not_found(exc):
                return False
            raise

    def read_bytes(self, key: str) -> bytes:
        safe_key = _validate_any_storage_key(key)
        try:
            resp = self._client.get_object(Bucket=self._bucket, Key=safe_key)
        except ClientError as exc:
            if self._is_not_found(exc):
                raise StorageObjectNotFoundError("Requested storage object does not exist") from exc
            raise
        body = resp["Body"]
        chunks: list[bytes] = []
        total = 0
        try:
            for chunk in body.iter_chunks(chunk_size=_CHUNK_SIZE):
                if not chunk:
                    continue
                total += len(chunk)
                if total > self._max_object_bytes:
                    raise StorageIntegrityError(
                        f"Object size exceeds limit {self._max_object_bytes} bytes"
                    )
                chunks.append(chunk)
        finally:
            body.close()
        return b"".join(chunks)

    def verify_hash(self, key: str, expected_content_hash: str) -> bool:
        safe_key = _validate_any_storage_key(key)
        expected = _validate_sha256_hex(expected_content_hash)
        return self._compute_s3_object_sha256(safe_key) == expected

    def promote_to_approved(
        self,
        scope_id: UUID | str,
        document_version_id: UUID | str,
        quarantine_key: str,
        expected_content_hash: str,
    ) -> str:
        safe_qkey = validate_quarantine_key(scope_id, document_version_id, quarantine_key)
        expected = _validate_sha256_hex(expected_content_hash)
        approved_key = build_approved_key(document_version_id, expected)

        try:
            resp = self._client.get_object(Bucket=self._bucket, Key=safe_qkey)
        except ClientError as exc:
            if self._is_not_found(exc):
                raise StorageObjectNotFoundError("Quarantine object does not exist") from exc
            raise

        body = resp["Body"]
        with tempfile.TemporaryFile() as tmp:
            try:
                actual_hash, size_bytes = _stream_hash_and_copy(
                    body.iter_chunks(chunk_size=_CHUNK_SIZE),
                    tmp,
                    max_bytes=self._max_object_bytes,
                )
            finally:
                body.close()

            if actual_hash != expected:
                raise StorageIntegrityError(
                    f"Quarantine SHA-256 mismatch: expected={expected} actual={actual_hash}"
                )

            if self.exists(approved_key):
                existing_hash = self._compute_s3_object_sha256(approved_key)
                if existing_hash != expected:
                    raise StorageIntegrityError(
                        "Existing approved object hash does not match expected content_hash"
                    )
                return approved_key

            tmp.seek(0)
            checksum_b64 = base64.b64encode(bytes.fromhex(expected)).decode("ascii")
            try:
                self._client.put_object(
                    Bucket=self._bucket,
                    Key=approved_key,
                    Body=tmp,
                    ContentLength=size_bytes,
                    ContentType="application/pdf",
                    IfNoneMatch="*",
                    ChecksumSHA256=checksum_b64,
                )
            except ClientError as exc:
                if not self._is_precondition_failed(exc):
                    raise
                existing_hash = self._compute_s3_object_sha256(approved_key)
                if existing_hash != expected:
                    raise StorageIntegrityError(
                        "Existing approved object hash does not match expected content_hash"
                    ) from exc

        return approved_key
