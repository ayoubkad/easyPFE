"""Deterministic file upload validation (magic bytes, size bounds, filename sanitization).

Zero shell execution or external subprocess invocation.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from pathlib import PurePosixPath
from typing import BinaryIO

from backend.app.config import DEFAULT_MAX_PDF_SIZE_BYTES

PDF_MAGIC_PREFIX = b"%PDF-"
_PDF_HEADER_RE = re.compile(rb"^%PDF-[12]\.\d")
_SAFE_STEM_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MULTI_DOT_RE = re.compile(r"\.{2,}")
_MULTI_UNDERSCORE_RE = re.compile(r"_{2,}")
_FINAL_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.pdf$")
_WINDOWS_RESERVED_STEMS = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
MAX_FILENAME_LENGTH = 128


class FileValidationError(ValueError):
    """Base error for rejected untrusted uploads."""


class InvalidPdfMagicError(FileValidationError):
    """Raised when uploaded bytes do not begin with a valid %PDF- magic header."""


class FileSizeExceededError(FileValidationError):
    """Raised when uploaded file size exceeds the configured maximum."""


class InvalidFilenameError(FileValidationError):
    """Raised when an upload filename is empty, unsafe, or not a .pdf file."""


def sanitize_filename(filename: str) -> str:
    """Return a single-segment, traversal-free, ASCII-safe `.pdf` filename."""
    if not isinstance(filename, str):
        raise InvalidFilenameError("Filename must be a string")
    if "\x00" in filename:
        raise InvalidFilenameError("Filename must not contain null bytes")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in filename):
        raise InvalidFilenameError("Filename must not contain control characters")

    normalized = unicodedata.normalize("NFC", filename).strip()
    if not normalized:
        raise InvalidFilenameError("Filename must not be empty")

    # Normalize Windows and POSIX separators before extracting basename only.
    posix_path = PurePosixPath(normalized.replace("\\", "/"))
    candidate = posix_path.name
    if candidate in {"", ".", ".."}:
        raise InvalidFilenameError("Filename must reference a regular file")

    lower = candidate.lower()
    if not lower.endswith(".pdf"):
        raise InvalidFilenameError("Filename must end with .pdf")

    raw_stem = candidate[:-4]
    if not raw_stem or set(raw_stem) <= {"."}:
        raise InvalidFilenameError("Filename stem must not be empty")

    # Strip accents to ASCII safely, replace disallowed bytes with underscores.
    ascii_stem = unicodedata.normalize("NFKD", raw_stem).encode("ascii", "ignore").decode("ascii")
    cleaned = _SAFE_STEM_CHARS_RE.sub("_", ascii_stem)
    cleaned = _MULTI_DOT_RE.sub("_", cleaned)
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned)
    cleaned = cleaned.strip("._-")

    if not cleaned:
        raise InvalidFilenameError("Filename stem contains no valid characters")

    if cleaned.upper() in _WINDOWS_RESERVED_STEMS:
        cleaned = f"file_{cleaned}"

    max_stem_len = MAX_FILENAME_LENGTH - len(".pdf")
    if len(cleaned) > max_stem_len:
        cleaned = cleaned[:max_stem_len].rstrip("._-")
    if not cleaned:
        raise InvalidFilenameError("Filename stem is empty after truncation")

    result = f"{cleaned}.pdf"
    if not _FINAL_FILENAME_RE.match(result) or ".." in result or "/" in result or "\\" in result:
        raise InvalidFilenameError("Sanitized filename failed safety validation")
    return result


def _validate_pdf_header(header: bytes) -> None:
    if not header.startswith(PDF_MAGIC_PREFIX) or not _PDF_HEADER_RE.match(header):
        raise InvalidPdfMagicError("File does not start with a valid %PDF- magic header")


def validate_pdf_bytes(
    data: bytes | bytearray | memoryview,
    *,
    max_size_bytes: int = DEFAULT_MAX_PDF_SIZE_BYTES,
) -> str:
    """Validate PDF magic bytes and size bounds; return lowercase SHA-256 hex digest."""
    if max_size_bytes < 1:
        raise ValueError("max_size_bytes must be >= 1")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FileValidationError("PDF payload must be bytes-like")

    raw = bytes(data)
    if not raw:
        raise FileValidationError("PDF payload must not be empty")
    if len(raw) > max_size_bytes:
        raise FileSizeExceededError(
            f"PDF payload size {len(raw)} exceeds limit {max_size_bytes} bytes"
        )
    _validate_pdf_header(raw[:8])
    return hashlib.sha256(raw).hexdigest()


def validate_pdf_stream(
    stream: BinaryIO,
    *,
    max_size_bytes: int = DEFAULT_MAX_PDF_SIZE_BYTES,
    chunk_size: int = 65536,
) -> tuple[str, int]:
    """Stream-validate PDF magic bytes and max size; return (sha256_hex, size_bytes)."""
    if max_size_bytes < 1:
        raise ValueError("max_size_bytes must be >= 1")
    if chunk_size < 1:
        raise ValueError("chunk_size must be >= 1")

    hasher = hashlib.sha256()
    header = bytearray()
    header_checked = False
    total = 0

    while True:
        read_len = min(chunk_size, (max_size_bytes - total) + 1)
        chunk = stream.read(read_len)
        if not chunk:
            break
        total += len(chunk)
        if total > max_size_bytes:
            raise FileSizeExceededError(f"PDF stream exceeds limit {max_size_bytes} bytes")
        if not header_checked:
            needed = 8 - len(header)
            header.extend(chunk[:needed])
            if len(header) >= 8:
                _validate_pdf_header(bytes(header))
                header_checked = True
        hasher.update(chunk)

    if total == 0:
        raise FileValidationError("PDF stream must not be empty")
    if not header_checked:
        _validate_pdf_header(bytes(header))
    return hasher.hexdigest(), total
