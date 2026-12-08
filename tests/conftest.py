"""A fake PyMISP that behaves like MISP for the calls the job makes. No network."""

from __future__ import annotations

from typing import Any

import pytest

KEY = "TESTKEY-0123456789abcdefghijklmnopqrstuv"
URL = "https://misp.example.test"


def attr(i: int, type_: str = "attachment", deleted: bool = False, event: int | None = None) -> dict[str, Any]:
    value = f"file{i}.bin" if type_ == "attachment" else f"sample{i}.exe|{i:032x}"
    event_id = str(100 + i if event is None else event)
    return {"id": str(i), "event_id": event_id, "type": type_, "value": value, "deleted": deleted}


class FakeMISP:
    def __init__(self, attributes: list[dict[str, Any]] | None = None) -> None:
        self.attributes = {a["id"]: a for a in attributes or []}
        self.fail: dict[str, Any] = {}  # id -> response dict, or an exception to raise
        self.search_calls: list[dict[str, Any]] = []
        self.delete_calls: list[tuple[str, bool]] = []
        self.search_error: Any = None
        self.role = {"name": "admin", "perm_site_admin": True, "perm_sync": True}
        self.misp_instance_version = {"version": "2.5.53"}
        # event id -> published; events not listed are unpublished
        self.published: dict[str, bool] = {}
        self.publish_calls: list[tuple[str, bool]] = []
        self.publish_fail: dict[str, Any] = {}  # event id -> response dict, or an exception to raise

    def get_user(self) -> dict[str, Any]:
        return {"User": {"id": "1"}, "Role": self.role}

    def search(self, **kwargs: Any) -> Any:
        self.search_calls.append(kwargs)
        if self.search_error is not None:
            if isinstance(self.search_error, Exception):
                raise self.search_error
            return self.search_error
        types = kwargs["type_attribute"]
        deleted = kwargs.get("deleted")
        rows = [a for a in self.attributes.values() if a["type"] in types and (deleted == [0, 1] or not a["deleted"])]
        rows.sort(key=lambda a: int(a["id"]))
        limit, page = kwargs["limit"], kwargs["page"]
        rows = rows[(page - 1) * limit : page * limit]
        if kwargs.get("include_context"):
            rows = [
                {**a, "Event": {"id": a["event_id"], "published": self.published.get(a["event_id"], False)}}
                for a in rows
            ]
        return {"Attribute": rows}

    def delete_attribute(self, attribute_id: str, hard: bool = False) -> Any:
        self.delete_calls.append((attribute_id, hard))
        if attribute_id in self.fail:
            failure = self.fail[attribute_id]
            if isinstance(failure, Exception):
                raise failure
            return failure
        removed = self.attributes.pop(attribute_id)
        self.published[removed["event_id"]] = False  # MISP unpublishes the event
        return {"message": "Attribute deleted."}

    def publish(self, event_id: str, alert: bool = False) -> Any:
        self.publish_calls.append((event_id, alert))
        if event_id in self.publish_fail:
            failure = self.publish_fail[event_id]
            if isinstance(failure, Exception):
                raise failure
            return failure
        self.published[event_id] = True
        return {"saved": True, "success": True, "name": "Job queued", "message": "Job queued", "id": event_id}


@pytest.fixture
def env() -> dict[str, str]:
    return {"MISP_URL": URL, "MISP_KEY": KEY}
