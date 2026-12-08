"""Entry point: python -m purge. Exit codes: 0 success, 1 a deletion failed, 2 configuration/connection error."""

from __future__ import annotations

import os
import sys
import time
from dataclasses import asdict

from . import __version__, config
from .log import Logger, route_library_logs
from .runner import PermissionProblem, check_permissions, connect, run

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_CONFIG = 2


def main(env: dict[str, str] | None = None) -> int:
    env = dict(os.environ) if env is None else env
    try:
        log_format = config.parse_log_format(env)
    except config.ConfigError:
        log_format = "json"
    log = Logger(log_format)
    # Mask the key in every line even before it has been validated.
    log.add_secret(env.get("MISP_KEY", "").strip())
    route_library_logs(log)

    try:
        cfg = config.load(env)
    except config.ConfigError as exc:
        log.error("config_error", error=str(exc))
        return EXIT_CONFIG

    log.info(
        "start",
        version=__version__,
        url=cfg.url,
        types=list(cfg.types),
        include_soft_deleted=cfg.include_soft_deleted,
        page_size=cfg.page_size,
        max_rounds=cfg.max_rounds,
        timeout=cfg.timeout,
        verify_ssl=cfg.verify_ssl,
        dry_run=cfg.dry_run,
        republish=cfg.republish,
    )
    if not cfg.verify_ssl:
        log.warning("tls_verification_disabled", message="MISP_VERIFY_SSL=false: use for testing only")

    started = time.monotonic()
    try:
        misp = connect(cfg)
        check_permissions(misp, cfg, log)
        version = misp.misp_instance_version
    except PermissionProblem as exc:
        log.error("permission_error", error=str(exc))
        return EXIT_CONFIG
    except Exception as exc:
        log.error("connection_error", error=f"{type(exc).__name__}: {exc}"[:1000])
        return EXIT_CONFIG
    log.info("connected", misp_version=version.get("version") if isinstance(version, dict) else None)

    result = run(misp, cfg, log)
    result.duration_seconds = round(time.monotonic() - started, 3)
    summary = asdict(result)
    if result.stopped == "search_failed":
        log.error("summary", **summary)
        return EXIT_CONFIG
    if result.failed or result.republish_failed:
        log.error("summary", **summary)
        return EXIT_FAILED
    log.info("summary", **summary)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
