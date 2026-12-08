"""Structured logging to stdout (one JSON object per line, or plain text)."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any, TextIO

REDACTED = "[REDACTED]"
MIN_SECRET = 8


class Logger:
    def __init__(self, fmt: str = "json", stream: TextIO | None = None) -> None:
        self.fmt = fmt
        self.stream = stream
        self._secrets: list[str] = []

    def add_secret(self, secret: str) -> None:
        """Mask this value anywhere it would appear in output (defence in depth).

        Very short values are skipped: masking them would garble unrelated text.
        Real MISP keys are 40 characters."""
        if len(secret) >= MIN_SECRET:
            self._secrets.append(secret)

    def _redact(self, text: str) -> str:
        for s in self._secrets:
            text = text.replace(s, REDACTED)
        return text

    def log(self, level: str, event: str, **fields: Any) -> None:
        ts = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        if self.fmt == "json":
            line = json.dumps({"timestamp": ts, "level": level, "event": event, **fields}, default=str)
        else:
            extra = " ".join(f"{k}={json.dumps(v, default=str)}" for k, v in fields.items())
            line = f"{ts} {level:<7} {event}" + (f" {extra}" if extra else "")
        stream = self.stream or sys.stdout
        stream.write(self._redact(line) + "\n")
        stream.flush()

    def info(self, event: str, **fields: Any) -> None:
        self.log("INFO", event, **fields)

    def warning(self, event: str, **fields: Any) -> None:
        self.log("WARNING", event, **fields)

    def error(self, event: str, **fields: Any) -> None:
        self.log("ERROR", event, **fields)


class _Bridge(logging.Handler):
    """Forward PyMISP's own warnings and errors into our structured log."""

    def __init__(self, logger: Logger) -> None:
        super().__init__(logging.WARNING)
        self.logger = logger

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        level = "ERROR" if record.levelno >= logging.ERROR else "WARNING"
        self.logger.log(level, "pymisp_log", message=message[:1000])


def route_library_logs(logger: Logger) -> None:
    lib = logging.getLogger("pymisp")
    for h in list(lib.handlers):
        if isinstance(h, _Bridge):
            lib.removeHandler(h)
    lib.addHandler(_Bridge(logger))
    lib.setLevel(logging.WARNING)
    lib.propagate = False
