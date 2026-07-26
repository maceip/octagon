"""Simple API-key auth middleware helpers."""

from __future__ import annotations

from fastapi import Header, HTTPException, status

from octagon.core.settings import get_settings


async def require_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> str:
    settings = get_settings()
    keys = settings.api_key_set()
    if not keys:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="API keys not configured")
    if not x_api_key or x_api_key not in keys:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing API key")
    return x_api_key
