"""Safe local storage for uploaded captures and generated reports.

Uploads never keep their original filename on disk. A random name plus a
validated extension is used instead, which removes path traversal, symlink
tricks, control characters and case-collision issues in one step. The original
name is retained only as escaped metadata for display.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Iterator
from pathlib import Path

UNSAFE_NAME_CHARS = re.compile(r"[^A-Za-z0-9._-]")
MAX_DISPLAY_NAME = 200
CHUNK = 1 << 20


class UploadRejected(Exception):
    """Raised when an upload fails validation. Carries a stable code."""

    def __init__(self, code: str, message: str, detail: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail


def sanitize_display_name(name: str) -> str:
    """Reduce a user-supplied filename to something safe to store and render."""
    name = (name or "capture").replace("\\", "/").split("/")[-1]
    name = UNSAFE_NAME_CHARS.sub("_", name).strip("._") or "capture"
    return name[:MAX_DISPLAY_NAME]


def validate_extension(name: str, allowed: tuple[str, ...]) -> str:
    """Return the lowercase extension, or raise :class:`UploadRejected`."""
    suffix = Path(sanitize_display_name(name)).suffix.lower()
    if suffix not in allowed:
        raise UploadRejected(
            "unsupported_extension",
            f"File extension '{suffix or '(none)'}' is not accepted",
            f"allowed extensions: {', '.join(allowed)}",
        )
    return suffix


def random_stored_name(extension: str) -> str:
    return f"{secrets.token_hex(16)}{extension}"


def resolve_within(base: Path, name: str) -> Path:
    """Resolve ``name`` under ``base``, refusing anything that escapes it."""
    base = base.resolve()
    candidate = (base / name).resolve()
    if not candidate.is_relative_to(base):
        raise UploadRejected(
            "path_traversal",
            "Resolved path escapes the configured storage directory",
            f"rejected name: {sanitize_display_name(name)}",
        )
    return candidate


def stream_to_file(
    chunks: Iterator[bytes], destination: Path, *, max_bytes: int
) -> tuple[int, str]:
    """Write ``chunks`` to disk, hashing as we go. Returns ``(size, sha256)``.

    The size limit is enforced while streaming so an oversized upload never
    lands on disk in full.
    """
    digest = hashlib.sha256()
    total = 0
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        with destination.open("wb") as handle:
            for chunk in chunks:
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    handle.close()
                    destination.unlink(missing_ok=True)
                    raise UploadRejected(
                        "file_too_large",
                        f"Upload exceeds the configured limit of {max_bytes} bytes",
                        f"aborted after {total} bytes",
                    )
                digest.update(chunk)
                handle.write(chunk)
    except UploadRejected:
        raise
    except OSError as exc:  # pragma: no cover - disk failure
        destination.unlink(missing_ok=True)
        raise UploadRejected(
            "storage_error", "Could not write the upload to disk", str(exc)
        ) from exc

    if total == 0:
        destination.unlink(missing_ok=True)
        raise UploadRejected("empty_file", "Uploaded file is empty")
    return total, digest.hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(CHUNK):
            digest.update(block)
    return digest.hexdigest()
