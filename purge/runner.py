"""Search and hard-delete loop on top of PyMISP."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from pymisp import PyMISP

from . import __version__
from .config import Config
from .log import Logger

# Dry run: how many matching attributes to list individually.
DRY_RUN_SAMPLE = 20
# Longest attribute value or error text written to the log.
MAX_FIELD = 300


class SearchError(Exception):
    """MISP could not be queried."""


class PermissionProblem(Exception):
    """The API key cannot do what the job needs."""


@dataclass
class Result:
    found: int = 0
    deleted: int = 0
    failed: int = 0
    rounds: int = 0
    dry_run: bool = False
    stopped: str = "done"  # done | no_progress | max_rounds | search_failed
    republished: int = 0
    republish_failed: int = 0
    duration_seconds: float = 0.0


@dataclass
class _Progress:
    seen: set[str] = field(default_factory=set)  # attribute ids found
    failed: set[str] = field(default_factory=set)  # attribute ids that could not be deleted
    was_published: dict[str, bool] = field(default_factory=dict)  # event id -> state when first seen
    touched: set[str] = field(default_factory=set)  # event ids with at least one deletion

    def note_events(self, attributes: list[dict[str, Any]]) -> None:
        """Remember each event's published state the first time one of its attributes shows up,
        which is always before this run has deleted anything in it."""
        for a in attributes:
            event = a.get("Event") or {}
            self.was_published.setdefault(str(a.get("event_id")), _truthy(event.get("published")))

    def to_republish(self) -> list[str]:
        return sorted((e for e in self.touched if self.was_published.get(e)), key=lambda e: (len(e), e))


def _truthy(value: Any) -> bool:
    return value is True or str(value).strip().lower() in ("1", "true")


def _short(text: Any) -> str:
    text = str(text)
    return text if len(text) <= MAX_FIELD else text[:MAX_FIELD] + "..."


def display_value(attr: dict[str, Any]) -> str:
    """Value safe to log: a malware-sample is 'filename|md5', keep the filename only."""
    value = str(attr.get("value", ""))
    if attr.get("type") == "malware-sample":
        value = value.split("|", 1)[0]
    return _short(value)


def describe(attr: dict[str, Any]) -> dict[str, Any]:
    return {
        "attribute_id": str(attr.get("id")),
        "event_id": str(attr.get("event_id")),
        "type": attr.get("type"),
        "value": display_value(attr),
        "soft_deleted": _truthy(attr.get("deleted")),
    }


def connect(cfg: Config) -> PyMISP:
    """Open a PyMISP session. PyMISP itself calls the server here (version and user checks)."""
    if not cfg.verify_ssl:
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    return PyMISP(
        cfg.url,
        cfg.key,
        ssl=cfg.verify_ssl,
        timeout=cfg.timeout,
        tool=f"misp-attachment-purge/{__version__}",
    )


def check_permissions(misp: PyMISP, cfg: Config, log: Logger) -> None:
    user = misp.get_user()  # the key's own user, raw JSON
    if not isinstance(user, dict) or "errors" in user:
        raise PermissionProblem(f"cannot read the API key's user: {_short(user)}")
    role = user.get("Role") or {}
    if not _truthy(role.get("perm_site_admin")):
        raise PermissionProblem(f"the API key's user is not a site admin (role {role.get('name')!r})")
    if cfg.include_soft_deleted and not _truthy(role.get("perm_sync")):
        # MISP 2.5 only returns soft-deleted attributes to roles with perm_sync.
        log.warning(
            "soft_deleted_not_visible",
            message="role lacks perm_sync: MISP will not return soft-deleted attributes",
            role=role.get("name"),
        )


def search_page(misp: PyMISP, cfg: Config, page: int) -> list[dict[str, Any]]:
    response = misp.search(
        controller="attributes",
        type_attribute=list(cfg.types),
        # [0, 1]: active and soft-deleted. None leaves MISP's default (active only).
        deleted=[0, 1] if cfg.include_soft_deleted else None,
        limit=cfg.page_size,
        page=page,
        with_attachments=False,  # never download file contents
        # Event context (with Event.published) only when republishing needs it
        include_context=True if cfg.republish else None,
        pythonify=False,
    )
    if not isinstance(response, dict) or "errors" in response:
        raise SearchError(_short(response))
    attributes = response.get("Attribute", [])
    if not isinstance(attributes, list):
        raise SearchError(f"unexpected search response: {_short(response)}")
    return attributes


def delete_one(misp: PyMISP, attribute_id: str) -> str | None:
    """Hard-delete one attribute. Returns None on success, an error text otherwise."""
    try:
        response = misp.delete_attribute(attribute_id, hard=True)
    except Exception as exc:  # PyMISP raises on HTTP 5xx and network errors
        return _short(f"{type(exc).__name__}: {exc}")
    if not isinstance(response, dict):
        return _short(f"unexpected response: {response!r}")
    if "errors" in response:
        return _short(response["errors"])
    if "ShadowAttribute" in response:
        # PyMISP falls back to a delete proposal on HTTP 403.
        return "MISP created a delete proposal instead of deleting: the key lacks permission"
    if "deleted" not in str(response.get("message", "")).lower():
        return _short(f"unexpected response: {response}")
    return None


def publish_one(misp: PyMISP, event_id: str) -> str | None:
    """Publish one event without e-mail alerts. Returns None on success, an error text otherwise."""
    try:
        response = misp.publish(event_id, alert=False)
    except Exception as exc:
        return _short(f"{type(exc).__name__}: {exc}")
    if not isinstance(response, dict):
        return _short(f"unexpected response: {response!r}")
    if "errors" in response:
        return _short(response["errors"])
    if not (_truthy(response.get("saved")) or _truthy(response.get("success"))):
        return _short(f"unexpected response: {response}")
    return None


def _dry_run(misp: PyMISP, cfg: Config, log: Logger, result: Result, progress: _Progress) -> None:
    for page in range(1, cfg.max_rounds + 1):
        attributes = search_page(misp, cfg, page)
        result.rounds = page
        new = [a for a in attributes if str(a.get("id")) not in progress.seen]
        progress.note_events(new)
        for attr in new:
            progress.seen.add(str(attr.get("id")))
            progress.touched.add(str(attr.get("event_id")))
            if len(progress.seen) <= DRY_RUN_SAMPLE:
                log.info("would_delete", **describe(attr))
        log.info("found", round=page, count=len(new))
        if len(attributes) < cfg.page_size or not new:
            break
    else:
        result.stopped = "max_rounds"


def _purge(misp: PyMISP, cfg: Config, log: Logger, result: Result, progress: _Progress) -> None:
    failed = progress.failed
    for round_no in range(1, cfg.max_rounds + 1):
        # Deleted attributes drop out of the results, so always read page 1 again.
        attributes = search_page(misp, cfg, 1)
        result.rounds = round_no
        todo = [a for a in attributes if str(a.get("id")) not in failed]
        progress.seen.update(str(a.get("id")) for a in todo)
        progress.note_events(todo)
        log.info("found", round=round_no, count=len(todo))
        if not todo:
            if attributes:  # only attributes that already failed are left in view
                result.stopped = "no_progress"
            break
        deleted_now = 0
        for attr in todo:
            info = describe(attr)
            error = delete_one(misp, info["attribute_id"])
            if error is None:
                deleted_now += 1
                progress.touched.add(info["event_id"])
                log.info("deleted", **info)
            else:
                failed.add(info["attribute_id"])
                log.error("delete_failed", **info, error=error)
        result.deleted += deleted_now
        if deleted_now == 0:
            result.stopped = "no_progress"
            break
    else:
        result.stopped = "max_rounds"


def run(misp: PyMISP, cfg: Config, log: Logger) -> Result:
    """Find and hard-delete (or, in a dry run, list) every matching attribute."""
    result = Result(dry_run=cfg.dry_run)
    progress = _Progress()
    started = time.monotonic()
    try:
        (_dry_run if cfg.dry_run else _purge)(misp, cfg, log, result, progress)
    except SearchError as exc:
        result.stopped = "search_failed"
        log.error("search_failed", error=str(exc))
    except Exception as exc:  # network errors, timeouts, server errors during search
        result.stopped = "search_failed"
        log.error("search_failed", error=_short(f"{type(exc).__name__}: {exc}"))
    result.found = len(progress.seen)
    result.failed = len(progress.failed)
    if result.stopped == "max_rounds":
        log.warning("max_rounds_reached", rounds=result.rounds, message="matching attributes may remain")
    if cfg.republish:
        # Also after a failed search: events already touched must not stay unpublished.
        events = progress.to_republish()
        if cfg.dry_run:
            log.info("would_republish", count=len(events), event_ids=events[:DRY_RUN_SAMPLE])
        for event_id in [] if cfg.dry_run else events:
            error = publish_one(misp, event_id)
            if error is None:
                result.republished += 1
                log.info("republished", event_id=event_id)
            else:
                result.republish_failed += 1
                log.error("republish_failed", event_id=event_id, error=error)
    result.duration_seconds = round(time.monotonic() - started, 3)
    return result
