"""Tests for MAYO attestation via maceip/tamayo helper."""

from __future__ import annotations

from pathlib import Path

import pytest

from octagon_core.attestation import AttestationEngine


@pytest.fixture(scope="module")
def engine(tmp_path_factory: pytest.TempPathFactory) -> AttestationEngine:
    bin_path = tmp_path_factory.mktemp("mayo-bin") / "octagon-mayo"
    eng = AttestationEngine(binary=bin_path)
    eng.ensure_binary()
    return eng


def test_sign_and_verify_bundle(engine: AttestationEngine) -> None:
    public_key, private_key = engine.generate_keypair()
    bundle = engine.sign_bundle(
        sarif_hash="a" * 64,
        sbom_hash="b" * 64,
        trace_hash="c" * 64,
        private_key=private_key,
    )
    assert bundle["algorithm"] == "MAYO_1"
    assert "signature_b64" in bundle
    assert engine.verify_bundle(bundle, public_key) is True


def test_verify_rejects_tampered_hashes(engine: AttestationEngine) -> None:
    public_key, private_key = engine.generate_keypair()
    bundle = engine.sign_bundle(
        sarif_hash="1" * 64,
        sbom_hash="2" * 64,
        trace_hash="3" * 64,
        private_key=private_key,
    )
    bundle["sarif_sha256"] = "f" * 64
    # Rebuild message from hashes path by dropping message_b64
    bundle.pop("message_b64", None)
    assert engine.verify_bundle(bundle, public_key) is False


def test_binary_is_local_file(engine: AttestationEngine) -> None:
    path = engine.ensure_binary()
    assert path.is_file()
    assert Path(path).stat().st_size > 0
