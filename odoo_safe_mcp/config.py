"""Configuration loaded from environment variables (set in the MCP client config or a .env file)."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple
from urllib.parse import urlparse

DEFAULT_GUARD_URL = "https://odoosafemcp.stream"


def _guard_base_url(raw: str) -> str:
    """Accept both the base URL and the legacy '.../v1/guard' endpoint."""
    url = (raw or DEFAULT_GUARD_URL).strip().rstrip("/")
    for suffix in ("/v1/guard", "/v1", "/v2"):
        if url.endswith(suffix):
            url = url[: -len(suffix)]
    return url


def _parse_pii_mode(raw: str) -> str:
    """off | mask | strict. Unknown values fail CLOSED to strict: a typo must never silently disable the shield."""
    mode = (raw or "").strip().lower()
    if not mode or mode in ("off", "0", "false", "no", "none", "disabled"):
        return "off"
    if mode in ("mask", "masked", "masking"):
        return "mask"
    return "strict"


_FALSY = ("", "0", "false", "no", "off", "none", "disabled")
_TRUTHY = ("1", "true", "yes", "on", "enabled", "y", "si", "sí")


def _parse_dry_run(raw: str) -> bool:
    """Any non-empty value other than an explicit 'off' keeps the simulation ON (fail-closed: 'on' used to mean off)."""
    return (raw or "").strip().lower() not in _FALSY


def bool_flag_was_coerced(raw: str) -> bool:
    mode = (raw or "").strip().lower()
    return mode not in _FALSY and mode not in _TRUTHY


def pii_mode_was_coerced(raw: str) -> bool:
    """True when ODOO_PII_MODE holds a value that is not one of the documented ones (doctor warns about it)."""
    mode = (raw or "").strip().lower()
    return bool(mode) and mode not in ("off", "mask", "strict")


def _parse_company_ids(raw: str) -> Tuple[int, ...]:
    text = (raw or "").strip()
    if not text:
        return ()
    ids = []
    for part in text.split(","):
        token = part.strip()
        if not token:
            continue
        try:
            cid = int(token)
        except ValueError:
            continue
        if cid > 0 and cid not in ids:
            ids.append(cid)
    # Fail-closed sentinel when ODOO_ALLOWED_COMPANY_IDS is non-empty yet contains no valid positive ID
    return tuple(ids) if ids else (-1,)


def _parse_positive_float(raw: str) -> Optional[float]:
    token = (raw or "").strip()
    if not token:
        return None
    try:
        val = float(token)
        return val if val >= 0 else None
    except ValueError:
        return None


@dataclass(frozen=True)
class Config:
    url: str
    db: str
    username: str
    api_key: str
    guard_key: str
    guard_url: str
    timeout: float
    dry_run: bool
    approval_wait: float
    state_dir: Path
    pii_mode: str = "off"
    allowed_company_ids: Tuple[int, ...] = ()
    draft_max_amount: Optional[float] = None

    @property
    def has_credentials(self) -> bool:
        return bool(self.url and self.db and self.username and self.api_key)

    @property
    def has_pro(self) -> bool:
        return bool(self.guard_key)

    def get(self, key: str, default=None):
        """dict-style access kept for backward compatibility with 2.x helpers."""
        return getattr(self, key, default)

    def __getitem__(self, key: str):
        return getattr(self, key)


def localhost_warning(url: str) -> str | None:
    """On Windows 'localhost' resolves to IPv6 first: measured ~21 s per call vs ~1 s with 127.0.0.1."""
    host = (urlparse(url).hostname or "").lower()
    if host == "localhost" and sys.platform == "win32":
        return (
            "ODOO_URL uses 'localhost': on Windows each call can take ~20 s (IPv6 fallback). "
            "Use http://127.0.0.1:<port> instead."
        )
    return None


def get_config() -> Config:
    try:
        timeout = float(os.getenv("ODOO_TIMEOUT", "30") or 30)
    except ValueError:
        timeout = 30.0
    try:
        approval_wait = float(os.getenv("ODOO_APPROVAL_WAIT_SECONDS", "25") or 0)
    except ValueError:
        approval_wait = 25.0
    state_dir = Path(os.getenv("ODOO_SAFE_STATE_DIR") or Path.home() / ".odoo-safe-mcp")
    return Config(
        url=os.getenv("ODOO_URL", "").strip().rstrip("/"),
        db=os.getenv("ODOO_DB", "").strip(),
        username=os.getenv("ODOO_USERNAME", "").strip(),
        api_key=os.getenv("ODOO_API_KEY", "") or os.getenv("ODOO_PASSWORD", ""),
        guard_key=os.getenv("ODOO_SAFE_GUARD_KEY", "").strip(),
        guard_url=_guard_base_url(os.getenv("ODOO_GUARD_PROXY_URL") or os.getenv("ODOO_GUARD_URL") or ""),
        timeout=timeout,
        dry_run=_parse_dry_run(os.getenv("ODOO_DRY_RUN", "")),
        approval_wait=max(0.0, min(approval_wait, 120.0)),
        state_dir=state_dir,
        pii_mode=_parse_pii_mode(os.getenv("ODOO_PII_MODE", "")),
        allowed_company_ids=_parse_company_ids(os.getenv("ODOO_ALLOWED_COMPANY_IDS", "")),
        draft_max_amount=_parse_positive_float(os.getenv("ODOO_DRAFT_MAX_AMOUNT", "")),
    )


def sanitize_error(msg: str, cfg: Config) -> str:
    """Scrub API keys, licence tokens, and raw PII from error strings before they reach the LLM."""
    sanitized = str(msg)
    for secret in (cfg.api_key, cfg.guard_key):
        secret = (secret or "").strip()
        if secret and len(secret) >= 4:
            sanitized = sanitized.replace(secret, "[REDACTED_SECRET]")
    if cfg.pii_mode != "off":
        from odoo_safe_mcp.rules import scrub_pii_text

        sanitized = scrub_pii_text(sanitized, cfg.pii_mode)
    return sanitized
