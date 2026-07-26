"""S3-compatible artifact storage abstraction built on obstore."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any, Protocol, cast, runtime_checkable
from urllib.parse import quote

import obstore as obs
from obstore.store import LocalStore, S3Store


@runtime_checkable
class ArtifactStore(Protocol):
    """Streaming artifact store protocol for Octagon job blobs."""

    def stream_write(self, uri: str, data: Iterator[bytes]) -> None:
        """Write bytes from an iterator to ``uri`` without buffering the whole object."""

    def stream_read(self, uri: str) -> Iterator[bytes]:
        """Yield chunks from ``uri`` without loading the whole object into memory."""

    def get_presigned_url(self, uri: str, expires_in: int = 3600) -> str:
        """Return a time-limited URL (or local file URI) for ``uri``."""

    def delete_prefix(self, prefix: str) -> None:
        """Delete all objects under ``prefix``."""


def _home_artifacts() -> Path:
    """Resolve the default local artifact root under ``~/.octagon/artifacts``."""
    override = os.environ.get("OCTAGON_ARTIFACTS_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".octagon" / "artifacts").resolve()


def _normalize_key(uri: str) -> str:
    """Strip scheme/prefix noise and return a store-relative object key."""
    key = uri.strip()
    for prefix in ("octagon://", "file://", "s3://"):
        if key.startswith(prefix):
            key = key[len(prefix) :]
            break
    return key.lstrip("/")


class ObstoreArtifactStore:
    """ArtifactStore implementation backed by obstore LocalStore or S3Store."""

    def __init__(self, store: LocalStore | S3Store, *, backend: str, root: str | None = None) -> None:
        """Create a store wrapper.

        Args:
            store: Underlying obstore store instance.
            backend: ``local`` or ``s3``.
            root: Local filesystem root when ``backend=local``.
        """
        self._store = store
        self._backend = backend
        self._root = root

    @property
    def raw_store(self) -> LocalStore | S3Store:
        """Underlying obstore store (for incremental writers)."""
        return self._store

    @classmethod
    def from_env(cls) -> ObstoreArtifactStore:
        """Construct a store from ``OCTAGON_STORAGE_BACKEND`` and related env vars."""
        backend = os.environ.get("OCTAGON_STORAGE_BACKEND", "local").strip().lower()
        if backend == "local":
            root = _home_artifacts()
            root.mkdir(parents=True, exist_ok=True)
            return cls(LocalStore(prefix=str(root)), backend="local", root=str(root))
        if backend == "s3":
            bucket = os.environ.get("OCTAGON_S3_BUCKET")
            if not bucket:
                raise ValueError("OCTAGON_S3_BUCKET is required when OCTAGON_STORAGE_BACKEND=s3")
            kwargs: dict[str, Any] = {}
            endpoint = os.environ.get("OCTAGON_S3_ENDPOINT")
            region = os.environ.get("OCTAGON_S3_REGION", "us-east-1")
            access_key = os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("OCTAGON_S3_ACCESS_KEY")
            secret_key = os.environ.get("AWS_SECRET_ACCESS_KEY") or os.environ.get(
                "OCTAGON_S3_SECRET_KEY"
            )
            if endpoint:
                kwargs["endpoint"] = endpoint
            if access_key and secret_key:
                kwargs["access_key_id"] = access_key
                kwargs["secret_access_key"] = secret_key
            kwargs["region"] = region
            kwargs["virtual_hosted_style_request"] = (
                os.environ.get("OCTAGON_S3_VIRTUAL_HOSTED", "false").lower() == "true"
            )
            return cls(S3Store(bucket, **kwargs), backend="s3")
        raise ValueError(f"unsupported OCTAGON_STORAGE_BACKEND={backend!r}")

    def stream_write(self, uri: str, data: Iterator[bytes]) -> None:
        """Stream-write an object via multipart-friendly put."""
        key = _normalize_key(uri)
        obs.put(self._store, key, data)

    def stream_read(self, uri: str) -> Iterator[bytes]:
        """Yield object bytes in fixed-size chunks."""
        key = _normalize_key(uri)
        result = obs.get(self._store, key)
        for chunk in result.stream(1024 * 1024):
            # obstore may yield bytes-like objects.
            yield bytes(chunk)

    def get_presigned_url(self, uri: str, expires_in: int = 3600) -> str:
        """Return a presigned HTTP URL (S3) or a ``file://`` URI (local)."""
        key = _normalize_key(uri)
        if self._backend == "local":
            if not self._root:
                raise RuntimeError("local artifact root is not configured")
            path = Path(self._root) / key
            return path.resolve().as_uri()
        s3 = cast(S3Store, self._store)
        signed = obs.sign(s3, "GET", [key], timedelta(seconds=expires_in))
        if isinstance(signed, dict):
            return str(signed.get(key) or next(iter(signed.values())))
        if isinstance(signed, list) and signed:
            return str(signed[0])
        return str(signed)

    def delete_prefix(self, prefix: str) -> None:
        """Delete every object whose key starts with ``prefix``."""
        norm = _normalize_key(prefix)
        to_delete: list[str] = []
        for batch in obs.list(self._store, prefix=norm):
            for item in batch:
                path = item["path"] if isinstance(item, dict) else getattr(item, "path", None)
                if path:
                    to_delete.append(str(path))
        if to_delete:
            # Delete in modest batches to avoid huge request payloads.
            step = 100
            for i in range(0, len(to_delete), step):
                obs.delete(self._store, to_delete[i : i + step])

    def uri_for(self, key: str) -> str:
        """Build a canonical URI for a relative object key."""
        clean = _normalize_key(key)
        if self._backend == "local":
            return f"octagon://{quote(clean)}"
        bucket = os.environ.get("OCTAGON_S3_BUCKET", "octagon")
        return f"s3://{bucket}/{clean}"
