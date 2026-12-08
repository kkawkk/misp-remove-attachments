import json

import pytest

import purge.__main__ as entry
from purge.config import load
from purge.log import Logger
from purge.runner import DRY_RUN_SAMPLE, display_value, run

from .conftest import KEY, FakeMISP, attr


def lines(capsys):
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def events(records, name):
    return [r for r in records if r["event"] == name]


def run_with(env, fake, **extra):
    env.update({k: str(v) for k, v in extra.items()})
    return run(fake, load(env), Logger("json"))


# --- search parameters -------------------------------------------------------


def test_search_parameters(env):
    fake = FakeMISP()
    run_with(env, fake, PURGE_PAGE_SIZE=7)
    call = fake.search_calls[0]
    assert call["controller"] == "attributes"
    assert call["type_attribute"] == ["attachment", "malware-sample"]
    assert call["deleted"] == [0, 1]
    assert call["limit"] == 7
    assert call["page"] == 1
    assert call["with_attachments"] is False
    assert call["pythonify"] is False


def test_soft_deleted_excluded_when_disabled(env):
    fake = FakeMISP([attr(1), attr(2, deleted=True)])
    result = run_with(env, fake, PURGE_INCLUDE_SOFT_DELETED="false")
    assert fake.search_calls[0]["deleted"] is None
    assert result.deleted == 1
    assert "2" in fake.attributes


# --- purge loop ----------------------------------------------------------------


def test_deletes_everything_including_soft_deleted(env, capsys):
    items = [attr(i) for i in range(1, 6)] + [attr(6, "malware-sample", deleted=True), attr(7, "ip-dst")]
    fake = FakeMISP(items)
    result = run_with(env, fake, PURGE_PAGE_SIZE=2)
    assert list(fake.attributes) == ["7"]  # only the non-matching type survives
    assert all(hard for _, hard in fake.delete_calls)
    assert (result.found, result.deleted, result.failed) == (6, 6, 0)
    assert result.rounds == 4  # 3 rounds of deletions, 1 that finds nothing
    assert result.stopped == "done"
    assert all(c["page"] == 1 for c in fake.search_calls)  # always page 1
    records = lines(capsys)
    assert len(events(records, "deleted")) == 6


def test_stops_when_results_empty(env):
    fake = FakeMISP()
    result = run_with(env, fake)
    assert result.rounds == 1
    assert len(fake.search_calls) == 1
    assert fake.delete_calls == []
    assert result.stopped == "done"


def test_stops_when_no_progress(env, capsys):
    fake = FakeMISP([attr(1), attr(2)])
    fake.fail = {"1": {"errors": (403, {"message": "nope"})}, "2": RuntimeError("boom")}
    result = run_with(env, fake)
    assert result.stopped == "no_progress"
    assert result.rounds == 1
    assert (result.found, result.deleted, result.failed) == (2, 0, 2)
    assert len(fake.delete_calls) == 2
    failures = events(lines(capsys), "delete_failed")
    assert {f["attribute_id"] for f in failures} == {"1", "2"}
    assert "nope" in failures[0]["error"]
    assert "RuntimeError: boom" in failures[1]["error"]


def test_failed_attribute_not_retried(env):
    # Round 1 deletes 2, fails 1; round 2 sees only the failed one and stops.
    fake = FakeMISP([attr(1), attr(2)])
    fake.fail = {"1": {"errors": "x"}}
    result = run_with(env, fake)
    assert (result.deleted, result.failed, result.rounds) == (1, 1, 2)
    assert result.stopped == "no_progress"
    assert [i for i, _ in fake.delete_calls] == ["1", "2"]


@pytest.mark.parametrize(
    "response",
    [
        {"errors": (404, {"message": "Invalid attribute"})},
        {"ShadowAttribute": {"id": "9"}},  # PyMISP's proposal fallback on 403
        {"message": "something else"},
        "not a dict",
        None,
    ],
)
def test_unexpected_delete_responses_are_failures(env, response):
    fake = FakeMISP([attr(1)])
    fake.fail = {"1": response}
    result = run_with(env, fake)
    assert result.failed == 1
    assert result.deleted == 0


def test_max_rounds(env, capsys):
    fake = FakeMISP([attr(i) for i in range(1, 11)])
    result = run_with(env, fake, PURGE_PAGE_SIZE=2, PURGE_MAX_ROUNDS=3)
    assert result.rounds == 3
    assert result.deleted == 6
    assert result.stopped == "max_rounds"
    assert events(lines(capsys), "max_rounds_reached")


@pytest.mark.parametrize("error", [{"errors": (500, "x")}, ConnectionError("down")])
def test_search_failure(env, capsys, error):
    fake = FakeMISP([attr(1)])
    fake.search_error = error
    result = run_with(env, fake)
    assert result.stopped == "search_failed"
    assert events(lines(capsys), "search_failed")


# --- dry run --------------------------------------------------------------------


def test_dry_run_deletes_nothing(env, capsys):
    n = DRY_RUN_SAMPLE + 5
    fake = FakeMISP([attr(i) for i in range(1, n + 1)])
    result = run_with(env, fake, DRY_RUN="true", PURGE_PAGE_SIZE=10)
    assert fake.delete_calls == []
    assert len(fake.attributes) == n
    assert result.found == n
    assert result.deleted == 0
    assert result.rounds == 3
    assert [c["page"] for c in fake.search_calls] == [1, 2, 3]
    listed = events(lines(capsys), "would_delete")
    assert len(listed) == DRY_RUN_SAMPLE
    assert set(listed[0]) >= {"attribute_id", "event_id", "type", "value"}


def test_dry_run_exact_page_multiple(env):
    fake = FakeMISP([attr(i) for i in range(1, 5)])
    result = run_with(env, fake, DRY_RUN="true", PURGE_PAGE_SIZE=2)
    assert result.found == 4
    assert result.rounds == 3  # third page is empty


# --- logged values ----------------------------------------------------------------


def test_malware_sample_value_is_filename_only():
    assert display_value({"type": "malware-sample", "value": "evil.exe|d41d8cd98f00b204e9800998ecf8427e"}) == "evil.exe"
    assert display_value({"type": "attachment", "value": "report.pdf"}) == "report.pdf"
    assert display_value({"type": "attachment", "value": "a" * 1000}).endswith("...")


def test_text_format(capsys):
    Logger("text").info("found", count=3)
    out = capsys.readouterr().out
    assert " INFO    found count=3" in out


# --- entry point and exit codes -------------------------------------------------------


def run_main(monkeypatch, env, fake):
    monkeypatch.setattr(entry, "connect", lambda cfg: fake)
    return entry.main(env)


def test_exit_0(monkeypatch, env, capsys):
    assert run_main(monkeypatch, env, FakeMISP([attr(1)])) == 0
    records = lines(capsys)
    summary = events(records, "summary")[0]
    assert summary["level"] == "INFO"
    assert {"found", "deleted", "failed", "rounds", "dry_run", "duration_seconds"} <= set(summary)
    assert summary["deleted"] == 1
    assert all(r["timestamp"].endswith("Z") for r in records)


def test_exit_1_when_a_deletion_fails(monkeypatch, env, capsys):
    fake = FakeMISP([attr(1)])
    fake.fail = {"1": {"errors": "no"}}
    assert run_main(monkeypatch, env, fake) == 1
    assert events(lines(capsys), "summary")[0]["failed"] == 1


def test_exit_2_without_configuration(capsys):
    assert entry.main({}) == 2
    record = lines(capsys)[0]
    assert record["event"] == "config_error"
    assert "MISP_URL is required" in record["error"]


def test_exit_2_on_bad_log_format_still_logs_json(capsys, env):
    env["LOG_FORMAT"] = "xml"
    assert entry.main(env) == 2
    assert lines(capsys)[0]["event"] == "config_error"


def test_exit_2_on_connection_error(monkeypatch, env, capsys):
    def boom(cfg):
        raise ConnectionError("unreachable")

    monkeypatch.setattr(entry, "connect", boom)
    assert entry.main(env) == 2
    assert events(lines(capsys), "connection_error")


def test_exit_2_when_not_site_admin(monkeypatch, env, capsys):
    fake = FakeMISP([attr(1)])
    fake.role = {"name": "Org Admin", "perm_site_admin": False, "perm_sync": False}
    assert run_main(monkeypatch, env, fake) == 2
    assert fake.delete_calls == []
    assert events(lines(capsys), "permission_error")


def test_warns_when_role_cannot_see_soft_deleted(monkeypatch, env, capsys):
    fake = FakeMISP()
    fake.role = {"name": "custom", "perm_site_admin": True, "perm_sync": False}
    assert run_main(monkeypatch, env, fake) == 0
    assert events(lines(capsys), "soft_deleted_not_visible")


def test_exit_2_on_search_failure(monkeypatch, env):
    fake = FakeMISP()
    fake.search_error = {"errors": (403, "forbidden")}
    assert run_main(monkeypatch, env, fake) == 2


# --- the API key never appears in output --------------------------------------------------


def test_key_never_logged(monkeypatch, env, capsys):
    import logging

    fake = FakeMISP([attr(1), attr(2), attr(3, "malware-sample", deleted=True)])
    # Errors that echo the key back, as a careless server or library might.
    fake.fail = {"1": RuntimeError(f"auth header was {KEY}"), "2": {"errors": f"bad key {KEY}"}}
    monkeypatch.setattr(entry, "connect", lambda cfg: (logging.getLogger("pymisp").error("key=%s", KEY), fake)[1])
    for extra in ({}, {"DRY_RUN": "true"}, {"LOG_FORMAT": "text"}):
        assert entry.main({**env, **extra}) in (0, 1)

    def failing_connect(cfg):
        raise RuntimeError(f"cannot connect with {KEY}")

    monkeypatch.setattr(entry, "connect", failing_connect)
    assert entry.main(env) == 2
    assert entry.main({**env, "PURGE_TIMEOUT": KEY}) == 2  # key pasted into the wrong variable
    out = capsys.readouterr()
    assert KEY not in out.out
    assert KEY not in out.err
    assert KEY[:12] not in out.out
    assert "[REDACTED]" in out.out


def test_short_secret_does_not_garble_output(capsys):
    log = Logger("json")
    log.add_secret("x")
    log.info("connection_error", error="max retries exceeded")
    assert "max retries exceeded" in capsys.readouterr().out


# --- republishing (PURGE_REPUBLISH) ----------------------------------------------------------


def republish_fixture():
    # event 1: published, 2 attachments; event 2: unpublished; event 3: published, deletion fails
    fake = FakeMISP([attr(1, event=1), attr(2, event=1), attr(3, event=2), attr(4, event=3)])
    fake.published = {"1": True, "2": False, "3": True}
    fake.fail = {"4": {"errors": "no"}}
    return fake


def test_republish_off_by_default(env):
    fake = republish_fixture()
    result = run_with(env, fake)
    assert fake.publish_calls == []
    assert fake.search_calls[0]["include_context"] is None  # no event context fetched
    assert result.republished == 0
    assert fake.published["1"] is False  # MISP's unpublish stays


def test_republish_only_previously_published_and_touched(env, capsys):
    fake = republish_fixture()
    result = run_with(env, fake, PURGE_REPUBLISH="true", PURGE_PAGE_SIZE=1)
    assert fake.search_calls[0]["include_context"] is True
    # event 1 once (even though deleted over two rounds), never alerting;
    # event 2 was not published; event 3 lost no attribute so MISP did not unpublish it
    assert fake.publish_calls == [("1", False)]
    assert (result.republished, result.republish_failed) == (1, 0)
    assert fake.published == {"1": True, "2": False, "3": True}
    assert [r["event_id"] for r in events(lines(capsys), "republished")] == ["1"]


def test_republish_after_search_failure(env):
    fake = FakeMISP([attr(1, event=1), attr(2, event=1)])
    fake.published = {"1": True}
    calls = {"n": 0}
    real_search = fake.search

    def flaky_search(**kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise ConnectionError("gone")
        return real_search(**kwargs)

    fake.search = flaky_search
    result = run_with(env, fake, PURGE_REPUBLISH="true", PURGE_PAGE_SIZE=1)
    assert result.stopped == "search_failed"
    assert (result.found, result.deleted) == (1, 1)
    assert fake.publish_calls == [("1", False)]


@pytest.mark.parametrize("failure", [{"errors": (405, "nope")}, RuntimeError("down"), {"saved": False}])
def test_republish_failure_exits_1(monkeypatch, env, capsys, failure):
    fake = FakeMISP([attr(1, event=1)])
    fake.published = {"1": True}
    fake.publish_fail = {"1": failure}
    assert run_main(monkeypatch, {**env, "PURGE_REPUBLISH": "true"}, fake) == 1
    records = lines(capsys)
    assert events(records, "republish_failed")[0]["event_id"] == "1"
    assert events(records, "summary")[0]["republish_failed"] == 1


def test_dry_run_reports_events_to_republish(env, capsys):
    fake = republish_fixture()
    result = run_with(env, fake, PURGE_REPUBLISH="true", DRY_RUN="true")
    assert fake.publish_calls == []
    assert fake.delete_calls == []
    record = events(lines(capsys), "would_republish")[0]
    assert record["count"] == 2
    assert record["event_ids"] == ["1", "3"]
    assert result.republished == 0
