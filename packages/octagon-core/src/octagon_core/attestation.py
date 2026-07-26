"""MAYO post-quantum artifact attestation via maceip/tamayo (octagon-mayo IPC)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any


class AttestationError(RuntimeError):
    """Raised when MAYO signing or verification fails."""


def _package_root() -> Path:
    """Return ``packages/octagon-core`` root (contains ``go.mod`` / ``cmd``)."""
    # .../src/octagon_core/attestation.py -> parents[2] == packages/octagon-core
    return Path(__file__).resolve().parents[2]


def _default_bin_path() -> Path:
    """Preferred install location for the octagon-mayo helper binary."""
    override = os.environ.get("OCTAGON_MAYO_BIN")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".octagon" / "bin" / "octagon-mayo").resolve()


def _canonical_bundle_message(sarif_hash: str, sbom_hash: str, trace_hash: str) -> bytes:
    """Build a deterministic message over artifact SHA-256 digests."""
    payload = {
        "sarif_sha256": sarif_hash.lower(),
        "sbom_sha256": sbom_hash.lower(),
        "trace_sha256": trace_hash.lower(),
        "alg": "MAYO_1",
        "schema": "octagon.attestation.bundle.v1",
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class AttestationEngine:
    """Sign and verify artifact hash bundles with tamayo MAYO-1 signatures.

    Cryptography executes in a local Go helper linked against
    ``github.com/maceip/tamayo/mayo``. Verification is in-process on the helper
    side and performs no network or database I/O.
    """

    def __init__(self, binary: Path | None = None) -> None:
        """Create an engine bound to an ``octagon-mayo`` binary path."""
        self._binary = binary or _default_bin_path()

    def ensure_binary(self) -> Path:
        """Build the helper with the Go toolchain if it is missing."""
        if self._binary.is_file() and os.access(self._binary, os.X_OK):
            return self._binary
        root = _package_root()
        self._binary.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            "go",
            "build",
            "-o",
            str(self._binary),
            "./cmd/octagon-mayo",
        ]
        try:
            subprocess.run(
                cmd,
                cwd=str(root),
                check=True,
                capture_output=True,
                text=True,
            )
        except FileNotFoundError as exc:
            raise AttestationError("Go toolchain is required to build octagon-mayo") from exc
        except subprocess.CalledProcessError as exc:
            raise AttestationError(
                f"failed to build octagon-mayo: {exc.stderr or exc.stdout}"
            ) from exc
        return self._binary

    def _run_json(self, args: list[str], stdin: bytes | None = None) -> dict[str, Any]:
        """Run the helper and parse a JSON object from stdout."""
        binary = self.ensure_binary()
        try:
            completed = subprocess.run(
                [str(binary), *args],
                input=stdin,
                check=False,
                capture_output=True,
            )
        except OSError as exc:
            raise AttestationError(f"failed to execute {binary}: {exc}") from exc
        if completed.returncode != 0:
            err = completed.stderr.decode("utf-8", errors="replace")
            raise AttestationError(err.strip() or f"octagon-mayo exited {completed.returncode}")
        try:
            payload = json.loads(completed.stdout.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise AttestationError("octagon-mayo returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise AttestationError("octagon-mayo returned a non-object JSON payload")
        return payload

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Generate a MAYO-1 compact keypair.

        Returns:
            ``(public_key, private_key)`` raw compact key bytes.
        """
        out = self._run_json(["keygen"])
        return (
            base64.b64decode(str(out["public_key_b64"])),
            base64.b64decode(str(out["private_key_b64"])),
        )

    def sign_bundle(
        self,
        sarif_hash: str,
        sbom_hash: str,
        trace_hash: str,
        private_key: bytes,
    ) -> dict[str, Any]:
        """Sign the canonical hash bundle with MAYO-1.

        Args:
            sarif_hash: Hex SHA-256 of the SARIF report.
            sbom_hash: Hex SHA-256 of the CycloneDX SBOM.
            trace_hash: Hex SHA-256 of the execution trace log.
            private_key: Compact MAYO secret key bytes (CSK).

        Returns:
            A signature bundle dict containing algorithm, hashes, signature,
            and message digest metadata.
        """
        message = _canonical_bundle_message(sarif_hash, sbom_hash, trace_hash)
        message_sha256 = hashlib.sha256(message).hexdigest()
        out = self._run_json(
            [
                "sign",
                "-private-key-b64",
                base64.b64encode(private_key).decode("ascii"),
                "-message-b64",
                base64.b64encode(message).decode("ascii"),
            ]
        )
        return {
            "schema": "octagon.attestation.bundle.v1",
            "algorithm": out.get("algorithm", "MAYO_1"),
            "sarif_sha256": sarif_hash.lower(),
            "sbom_sha256": sbom_hash.lower(),
            "trace_sha256": trace_hash.lower(),
            "message_sha256": message_sha256,
            "signature_b64": out["signature_b64"],
            "message_b64": base64.b64encode(message).decode("ascii"),
        }

    def verify_bundle(self, bundle: dict[str, Any], public_key: bytes) -> bool:
        """Verify a MAYO-1 signature bundle against a compact public key.

        Args:
            bundle: Output of :meth:`sign_bundle` (or equivalent).
            public_key: Compact MAYO public key bytes (CPK).

        Returns:
            ``True`` when the signature is valid for the embedded hashes.
        """
        if "message_b64" in bundle:
            message = base64.b64decode(str(bundle["message_b64"]))
        else:
            message = _canonical_bundle_message(
                str(bundle["sarif_sha256"]),
                str(bundle["sbom_sha256"]),
                str(bundle["trace_sha256"]),
            )
        sig_b64 = str(bundle["signature_b64"])
        try:
            self._run_json(
                [
                    "verify",
                    "-public-key-b64",
                    base64.b64encode(public_key).decode("ascii"),
                    "-signature-b64",
                    sig_b64,
                    "-message-b64",
                    base64.b64encode(message).decode("ascii"),
                ]
            )
        except AttestationError:
            return False
        return True
