"""Constant-time fail-closed admin authentication helpers for BlockDawg Observatory.

Reads ``BLOCKDAWG_ADMIN_TOKEN`` from the environment (or an explicit test override).
Accepts either ``Authorization: Bearer <token>`` or ``X-BlockDawg-Admin-Token: <token>``.
Never logs, echoes, or serializes the secret token in responses or error messages.
"""

from __future__ import annotations

import hmac
import os
from typing import Mapping


class AdminAuthError(Exception):
    """Base error for admin auth failures carrying an explicit HTTP status code."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def get_configured_admin_token(override: str | None = None) -> str | None:
    """Return configured admin token if non-empty, else None."""
    raw = override if override is not None else os.getenv("BLOCKDAWG_ADMIN_TOKEN")
    if raw is None:
        return None
    stripped = raw.strip()
    return stripped if stripped else None


def extract_admin_token_from_headers(headers: Mapping[str, str] | None) -> str | None:
    """Extract candidate admin token from Authorization Bearer or X-BlockDawg-Admin-Token."""
    if not headers:
        return None
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    auth_header = lowered.get("authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    x_token = lowered.get("x-blockdawg-admin-token", "").strip()
    return x_token if x_token else None


def is_admin_authenticated(
    *,
    authorization: str | None = None,
    x_admin_token: str | None = None,
    configured_token: str | None = None,
) -> bool:
    """Constant-time check returning True iff token is configured and matches candidate."""
    expected = get_configured_admin_token(configured_token)
    if expected is None:
        return False
    candidate: str | None = None
    if authorization and authorization.strip().lower().startswith("bearer "):
        val = authorization.strip()[7:].strip()
        if val:
            candidate = val
    if candidate is None and x_admin_token and x_admin_token.strip():
        candidate = x_admin_token.strip()
    if not candidate:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


def require_admin_auth(
    *,
    authorization: str | None = None,
    x_admin_token: str | None = None,
    configured_token: str | None = None,
) -> None:
    """Fail-closed admin guard: 503 if unconfigured, 401 if missing or invalid."""
    expected = get_configured_admin_token(configured_token)
    if expected is None:
        raise AdminAuthError(
            503,
            "Admin review token not configured; public API is read-only.",
        )
    if not is_admin_authenticated(
        authorization=authorization,
        x_admin_token=x_admin_token,
        configured_token=expected,
    ):
        raise AdminAuthError(401, "Invalid or missing admin credentials.")
