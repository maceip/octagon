"""Octagon core package — schemas, storage, and MAYO attestation."""

from __future__ import annotations

from octagon_core.attestation import AttestationEngine
from octagon_core.sbom import SBOMManager
from octagon_core.schema import (
    Evidence,
    Finding,
    FindingKind,
    FindingSource,
    Job,
    JobStatus,
    Location,
    Severity,
    Workout,
)
from octagon_core.storage import ArtifactStore, ObstoreArtifactStore

__version__ = "0.1.0"

__all__ = [
    "ArtifactStore",
    "AttestationEngine",
    "Evidence",
    "Finding",
    "FindingKind",
    "FindingSource",
    "Job",
    "JobStatus",
    "Location",
    "ObstoreArtifactStore",
    "SBOMManager",
    "Severity",
    "Workout",
    "__version__",
]
