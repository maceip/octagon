"""Tests for local POSIX ArtifactStore streaming."""

from __future__ import annotations

from pathlib import Path

import pytest
from obstore.exceptions import BaseError, NotFoundError

from octagon_core.storage import ObstoreArtifactStore


@pytest.fixture()
def local_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ObstoreArtifactStore:
    monkeypatch.setenv("OCTAGON_STORAGE_BACKEND", "local")
    monkeypatch.setenv("OCTAGON_ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    return ObstoreArtifactStore.from_env()


def test_stream_write_read_and_presign(local_store: ObstoreArtifactStore, tmp_path: Path) -> None:
    uri = "jobs/j1/trace.log"
    chunks = [b"alpha-", b"beta-", b"gamma"]
    local_store.stream_write(uri, iter(chunks))

    got = b"".join(local_store.stream_read(uri))
    assert got == b"alpha-beta-gamma"

    url = local_store.get_presigned_url(uri, expires_in=60)
    assert url.startswith("file://")
    assert Path(tmp_path / "artifacts" / "jobs/j1/trace.log").read_bytes() == got


def test_delete_prefix(local_store: ObstoreArtifactStore) -> None:
    local_store.stream_write("jobs/j2/a.bin", iter([b"1"]))
    local_store.stream_write("jobs/j2/b.bin", iter([b"2"]))
    local_store.stream_write("jobs/other/c.bin", iter([b"3"]))
    local_store.delete_prefix("jobs/j2/")
    with pytest.raises((NotFoundError, BaseError, FileNotFoundError)):
        b"".join(local_store.stream_read("jobs/j2/a.bin"))
    assert b"".join(local_store.stream_read("jobs/other/c.bin")) == b"3"
