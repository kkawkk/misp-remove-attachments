"""Configuration from environment variables, validated at startup."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

# Azure Container Apps ingress cuts requests at 240 s.
MAX_TIMEOUT = 240

_TRUE = {"true", "1", "yes", "on"}
_FALSE = {"false", "0", "no", "off"}


class ConfigError(ValueError):
    """Invalid or missing configuration. Messages never contain the API key."""


@dataclass(frozen=True)
class Config:
    url: str
    key: str = field(repr=False)
    verify_ssl: bool = True
    types: tuple[str, ...] = ("attachment", "malware-sample")
    include_soft_deleted: bool = True
    page_size: int = 500
    max_rounds: int = 1000
    timeout: float = 230.0
    dry_run: bool = False
    republish: bool = False
    log_format: str = "json"


def parse_log_format(env: Mapping[str, str]) -> str:
    value = env.get("LOG_FORMAT", "").strip().lower() or "json"
    if value not in ("json", "text"):
        raise ConfigError(f"LOG_FORMAT must be 'json' or 'text', got {value!r}")
    return value


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in _TRUE:
        return True
    if raw in _FALSE:
        return False
    raise ConfigError(f"{name} must be true or false, got {raw!r}")


def _number(env: Mapping[str, str], name: str, default: float, kind: type, low: float, high: float | None) -> float:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = kind(raw)
    except ValueError:
        raise ConfigError(f"{name} must be {'an integer' if kind is int else 'a number'}, got {raw!r}") from None
    if value != value or value < low or (high is not None and value >= high):  # value != value: NaN
        limit = f"between {low} and {high} (exclusive)" if high is not None else f"at least {low}"
        raise ConfigError(f"{name} must be {limit}, got {raw!r}")
    return value


def load(env: Mapping[str, str] | None = None) -> Config:
    """Read and validate the configuration. Raises ConfigError on the first problem."""
    env = os.environ if env is None else env

    log_format = parse_log_format(env)

    url = env.get("MISP_URL", "").strip().rstrip("/")
    if not url:
        raise ConfigError("MISP_URL is required")
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("https", "http") or not parsed.hostname:
        raise ConfigError("MISP_URL must start with https:// (or http://) and include a host")

    key = env.get("MISP_KEY", "").strip()
    if not key:
        raise ConfigError("MISP_KEY is required")

    raw_types = env.get("PURGE_TYPES", "").strip() or "attachment,malware-sample"
    types: list[str] = []
    for t in raw_types.split(","):
        t = t.strip()
        if t and t not in types:
            types.append(t)
    if not types:
        raise ConfigError("PURGE_TYPES must list at least one attribute type")
    bad = [t for t in types if any(c.isspace() for c in t)]
    if bad:
        raise ConfigError(f"PURGE_TYPES contains invalid type names: {bad}")

    return Config(
        url=url,
        key=key,
        verify_ssl=_bool(env, "MISP_VERIFY_SSL", True),
        types=tuple(types),
        include_soft_deleted=_bool(env, "PURGE_INCLUDE_SOFT_DELETED", True),
        page_size=int(_number(env, "PURGE_PAGE_SIZE", 500, int, 1, 10001)),
        max_rounds=int(_number(env, "PURGE_MAX_ROUNDS", 1000, int, 1, None)),
        timeout=float(_number(env, "PURGE_TIMEOUT", 230.0, float, 1, MAX_TIMEOUT)),
        dry_run=_bool(env, "DRY_RUN", False),
        republish=_bool(env, "PURGE_REPUBLISH", False),
        log_format=log_format,
    )
