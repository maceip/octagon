"""OIDC auth hook interface (v1 stub; API keys remain the default)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    subject: str
    email: str | None = None
    scopes: tuple[str, ...] = ()


class OidcValidator(Protocol):
    """Pluggable validator for future OIDC / JWT integration."""

    def validate_bearer(self, token: str) -> AuthenticatedPrincipal:
        """Validate an Authorization: Bearer token and return a principal."""


class DisabledOidcValidator:
    """Default no-op validator — OIDC is not enabled in v1."""

    def validate_bearer(self, token: str) -> AuthenticatedPrincipal:
        raise NotImplementedError(
            "OIDC is not enabled. Use X-API-Key auth or provide a custom OidcValidator."
        )


def get_oidc_validator() -> OidcValidator:
    return DisabledOidcValidator()
