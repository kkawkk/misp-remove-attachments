import pytest

from purge.config import ConfigError, load

from .conftest import KEY, URL


def test_defaults(env):
    cfg = load(env)
    assert cfg.url == URL
    assert cfg.key == KEY
    assert cfg.verify_ssl is True
    assert cfg.types == ("attachment", "malware-sample")
    assert cfg.include_soft_deleted is True
    assert cfg.page_size == 500
    assert cfg.max_rounds == 1000
    assert cfg.timeout == 230
    assert cfg.dry_run is False
    assert cfg.republish is False
    assert cfg.log_format == "json"


def test_key_not_in_repr(env):
    assert KEY not in repr(load(env))


@pytest.mark.parametrize("missing", ["MISP_URL", "MISP_KEY"])
def test_required(env, missing):
    del env[missing]
    with pytest.raises(ConfigError, match=missing):
        load(env)


@pytest.mark.parametrize("missing", ["MISP_URL", "MISP_KEY"])
def test_required_blank(env, missing):
    env[missing] = "   "
    with pytest.raises(ConfigError, match=missing):
        load(env)


def test_trailing_slash_stripped(env):
    env["MISP_URL"] = URL + "//"
    assert load(env).url == URL


@pytest.mark.parametrize("url", ["misp.example.test", "ftp://misp.example.test", "https://", "https:///path"])
def test_bad_url(env, url):
    env["MISP_URL"] = url
    with pytest.raises(ConfigError, match="MISP_URL"):
        load(env)


@pytest.mark.parametrize(
    ("raw", "expected"), [("false", False), ("FALSE", False), ("0", False), ("no", False), ("True", True), ("1", True)]
)
def test_booleans(env, raw, expected):
    env.update(MISP_VERIFY_SSL=raw, DRY_RUN=raw, PURGE_INCLUDE_SOFT_DELETED=raw, PURGE_REPUBLISH=raw)
    cfg = load(env)
    assert cfg.republish is expected
    assert cfg.verify_ssl is expected
    assert cfg.dry_run is expected
    assert cfg.include_soft_deleted is expected


@pytest.mark.parametrize("name", ["MISP_VERIFY_SSL", "DRY_RUN", "PURGE_INCLUDE_SOFT_DELETED", "PURGE_REPUBLISH"])
def test_bad_boolean(env, name):
    env[name] = "maybe"
    with pytest.raises(ConfigError, match=name):
        load(env)


@pytest.mark.parametrize(
    ("name", "raw"),
    [
        ("PURGE_PAGE_SIZE", "abc"),
        ("PURGE_PAGE_SIZE", "0"),
        ("PURGE_PAGE_SIZE", "1.5"),
        ("PURGE_PAGE_SIZE", "20000"),
        ("PURGE_MAX_ROUNDS", "-1"),
        ("PURGE_MAX_ROUNDS", "ten"),
        ("PURGE_TIMEOUT", "240"),
        ("PURGE_TIMEOUT", "300"),
        ("PURGE_TIMEOUT", "0"),
        ("PURGE_TIMEOUT", "nan"),
        ("PURGE_TIMEOUT", "x"),
    ],
)
def test_bad_numbers(env, name, raw):
    env[name] = raw
    with pytest.raises(ConfigError, match=name):
        load(env)


def test_numbers(env):
    env.update(PURGE_PAGE_SIZE="50", PURGE_MAX_ROUNDS="3", PURGE_TIMEOUT="239.5")
    cfg = load(env)
    assert (cfg.page_size, cfg.max_rounds, cfg.timeout) == (50, 3, 239.5)


def test_types_parsed(env):
    env["PURGE_TYPES"] = " attachment , malware-sample,attachment,, "
    assert load(env).types == ("attachment", "malware-sample")


def test_empty_types_means_default(env):
    env["PURGE_TYPES"] = ""
    assert load(env).types == ("attachment", "malware-sample")


@pytest.mark.parametrize("raw", [" , ", "malware sample"])
def test_bad_types(env, raw):
    env["PURGE_TYPES"] = raw
    with pytest.raises(ConfigError, match="PURGE_TYPES"):
        load(env)


def test_log_format(env):
    env["LOG_FORMAT"] = "TEXT"
    assert load(env).log_format == "text"
    env["LOG_FORMAT"] = "xml"
    with pytest.raises(ConfigError, match="LOG_FORMAT"):
        load(env)
