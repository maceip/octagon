"""Octagon gym package — VulnGym curriculum and scoring."""

from __future__ import annotations

from octagon_gym.dataset import ATTRIBUTION, VulnGymDataset
from octagon_gym.runner import EpisodeRunner
from octagon_gym.scorer import GymScorer

__version__ = "0.1.0"

__all__ = [
    "ATTRIBUTION",
    "EpisodeRunner",
    "GymScorer",
    "VulnGymDataset",
    "__version__",
]
