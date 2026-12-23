"""Red-phase tests for `gha_sec_feed_eval.cli`.

`run(settings, *, http_get)` orchestrates the pipeline:
loader.parse_feed → filter.matched_categories → scoring →
enrich/{attack,d3fend,epss} → writer.write_outputs.

`main(argv)` is the argparse entry point that builds an AppSettings,
calls `run`, and returns an exit code.

Phase 2b — module 10 (cli half).
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

from gha_sec_feed_eval.cli import main, run
from gha_sec_feed_eval.config import AppSettings
from gha_sec_feed_eval.http_client import HttpClientError
from gha_sec_feed_eval.models import FeedRow

_FIXTURE_PATH = Path("tests/fixtures/feed-min.jsonl")
_FIXTURE_BYTES = _FIXTURE_PATH.read_bytes()


def _stub_get_returning_fixture(_url: str) -> bytes:
    return _FIXTURE_BYTES


def _settings(tmp_path: Path) -> AppSettings:
    """AppSettings pointing at tmp output_dir + real vendored data."""
    return AppSettings(
        feed_url="https://raw.githubusercontent.com/qte77/gha-sec-feed/main/data/feed.jsonl",
        data_dir=tmp_path,
        categories_file=Path("categories/default.yaml"),
        attack_data_path=Path("vendor/attack-stix.json"),
        d3fend_data_path=Path("vendor/d3fend-mappings.json"),
        offline=True,  # default tests skip the EPSS fetch path
    )


# MARK: run() — orchestration end-to-end


def test_run_produces_priority_jsonl_with_realistic_filter_results(tmp_path):
    """The 5-row fixture is intentionally realistic — only the rows with
    refs hitting categories/default.yaml keywords pass:

    * CVE-2021-44228 (Log4Shell) — `pydantic` ref → python ecosystem
    * CVE-2024-21626 (runc) — `alpine` ref → docker ecosystem

    The other 3 (CVE-2024-3094, CVE-2022-22965, CVE-2026-00001) have
    no keyword hits and are dropped. Pinning the realistic count
    catches both filter regressions (count drops) and accidental
    keyword-broadening regressions (count grows).
    """
    settings = _settings(tmp_path)
    run(settings, http_get=_stub_get_returning_fixture)
    text = (tmp_path / "priority.jsonl").read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if line.strip()]
    assert len(lines) == 2
    parsed_ids = {json.loads(line)["id"] for line in lines}
    assert parsed_ids == {"CVE-2021-44228", "CVE-2024-21626"}


def test_run_outputs_round_trip_through_priorityrow(tmp_path):
    """Every C2 line written must validate against the PriorityRow schema."""
    from gha_sec_feed_eval.models import PriorityRow

    settings = _settings(tmp_path)
    run(settings, http_get=_stub_get_returning_fixture)
    text = (tmp_path / "priority.jsonl").read_text(encoding="utf-8")
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        PriorityRow.model_validate_json(raw_line)


def test_run_drops_rows_with_no_matched_categories(tmp_path):
    """A row whose refs match no ecosystem must not appear in C2 output."""
    settings = _settings(tmp_path).model_copy(
        update={
            "categories_file": Path("categories/default.yaml"),
        }
    )
    # Feed contains ONE row whose only ref is example.com (no category match).
    no_match_payload = json.dumps(
        {
            "id": "CVE-9999-99999",
            "source": "nvd",
            "published": "2026-05-31T00:00:00Z",
            "severity": "low",
            "cvss": 2.0,
            "epss": 0.001,
            "kev": False,
            "refs": ["https://example.com/unrelated"],
            "schema_version": "1.0.0",
        }
    ).encode("utf-8")
    run(settings, http_get=lambda _u: no_match_payload)
    text = (tmp_path / "priority.jsonl").read_text(encoding="utf-8")
    assert text == ""


def test_run_lists_malware_rows_apart_without_filter_score_or_epss(monkeypatch, tmp_path):
    """A `ghsa-malware` row goes into the meta `malware` list even when it
    matches no category, gets no score, and needs no EPSS lookup: the only
    download is the feed itself."""
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    settings = _settings(tmp_path).model_copy(update={"offline": False})
    malware_row = {
        "id": "GHSA-2c8c-84w2-j38j",
        "source": "ghsa-malware",
        "published": "2026-12-20T08:00:00Z",
        "severity": "critical",
        "cvss": None,
        "epss": None,
        "kev": False,
        "refs": ["https://example.com/unrelated"],
        "vendors": ["evil-pkg"],
        "schema_version": "1.5.0",
    }

    def _feed_only(url: str) -> bytes:
        assert url == settings.feed_url, f"unexpected download: {url}"
        return json.dumps(malware_row).encode("utf-8")

    run(settings, http_get=_feed_only)
    assert (tmp_path / "priority.jsonl").read_text(encoding="utf-8") == ""
    meta = json.loads((tmp_path / "priority-meta.json").read_text(encoding="utf-8"))
    assert meta["total"] == 0
    assert [FeedRow.model_validate(m) for m in meta["malware"]] == [
        FeedRow.model_validate(malware_row)
    ]


def test_run_attaches_attack_techniques_when_vendor_has_mapping(tmp_path):
    """CVE-2021-44228 is in vendor/attack-stix.json — its C2 row must
    carry the corresponding attack_techniques list."""
    from gha_sec_feed_eval.models import PriorityRow

    settings = _settings(tmp_path)
    run(settings, http_get=_stub_get_returning_fixture)
    text = (tmp_path / "priority.jsonl").read_text(encoding="utf-8")
    rows = [PriorityRow.model_validate_json(ln) for ln in text.splitlines() if ln.strip()]
    by_id = {row.id: row for row in rows}
    assert by_id["CVE-2021-44228"].attack_techniques == ["T1190", "T1059", "T1203"]


def test_run_attaches_d3fend_countermeasures(tmp_path):
    """CVE-2021-44228 → ATT&CK T1190 → D3-NTA, D3-WAFC, D3-IRA per the
    vendored D3FEND subset."""
    from gha_sec_feed_eval.models import PriorityRow

    settings = _settings(tmp_path)
    run(settings, http_get=_stub_get_returning_fixture)
    text = (tmp_path / "priority.jsonl").read_text(encoding="utf-8")
    rows = [PriorityRow.model_validate_json(ln) for ln in text.splitlines() if ln.strip()]
    by_id = {row.id: row for row in rows}
    d3fends = by_id["CVE-2021-44228"].d3fend_countermeasures
    assert "D3-NTA" in d3fends
    assert "D3-WAFC" in d3fends


def test_run_writes_priority_meta_and_report(tmp_path):
    settings = _settings(tmp_path)
    run(settings, http_get=_stub_get_returning_fixture)
    assert (tmp_path / "priority.jsonl").exists()
    assert (tmp_path / "priority-meta.json").exists()
    assert (tmp_path / "REPORT.md").exists()


def test_run_stores_the_feed_address_without_its_query(tmp_path):
    """A token in `feed_url` must not reach the uploaded artifact (#75)."""
    settings = _settings(tmp_path).model_copy(
        update={"feed_url": "https://raw.githubusercontent.com/o/r/main/feed.jsonl?token=SECRET"}
    )
    run(settings, http_get=_stub_get_returning_fixture)
    meta = json.loads((tmp_path / "priority-meta.json").read_text(encoding="utf-8"))
    assert meta["input_source"] == "https://raw.githubusercontent.com/o/r/main/feed.jsonl"
    assert "SECRET" not in (tmp_path / "REPORT.md").read_text(encoding="utf-8")


def test_run_uses_meta_input_source_from_settings(tmp_path):
    settings = _settings(tmp_path)
    run(settings, http_get=_stub_get_returning_fixture)
    meta = json.loads((tmp_path / "priority-meta.json").read_text(encoding="utf-8"))
    assert meta["input_source"] == settings.feed_url


def test_run_meta_total_matches_c2_line_count(tmp_path):
    settings = _settings(tmp_path)
    run(settings, http_get=_stub_get_returning_fixture)
    meta = json.loads((tmp_path / "priority-meta.json").read_text(encoding="utf-8"))
    lines = [
        ln for ln in (tmp_path / "priority.jsonl").read_text("utf-8").splitlines() if ln.strip()
    ]
    assert meta["total"] == len(lines)


# MARK: scoring assertions on the fixture


def test_log4shell_falls_into_this_week_after_recency_decay(tmp_path):
    """CVE-2021-44228 (CVSS 10 + KEV + cisa-kev source for active-exploit
    bump + EPSS 0.97) scores 2 + 2 + 1.94 + 0 (no recency, 4+ years
    old) + 2 = 7.94 → this_week. The recency decay is load-bearing
    behaviour the formula deliberately encodes; pin it so a future
    re-tune doesn't silently collapse recency-distinguishability."""
    from gha_sec_feed_eval.models import PriorityRow

    settings = _settings(tmp_path)
    run(settings, http_get=_stub_get_returning_fixture)
    text = (tmp_path / "priority.jsonl").read_text(encoding="utf-8")
    rows = [PriorityRow.model_validate_json(ln) for ln in text.splitlines() if ln.strip()]
    by_id = {row.id: row for row in rows}
    log4shell = by_id["CVE-2021-44228"]
    assert log4shell.priority_category.value == "this_week"
    assert 7.0 < log4shell.priority_score < 8.0


# MARK: argparse CLI


def test_main_returns_0_on_success(monkeypatch, tmp_path):
    """Smoke: `main(argv)` returns 0 when the pipeline runs cleanly."""
    monkeypatch.setattr(
        "gha_sec_feed_eval.cli.http_get",
        _stub_get_returning_fixture,
    )
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    rc = main(
        [
            "--feed-url",
            "https://raw.githubusercontent.com/qte77/gha-sec-feed/main/data/feed.jsonl",
            "--output-dir",
            str(tmp_path),
            "--categories-file",
            "categories/default.yaml",
        ]
    )
    assert rc == 0
    assert (tmp_path / "priority.jsonl").exists()


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        ("priority_thresholds: {act_now: 8.0, this_week: 5.0}\n", "priority_thresholds"),
        ("priority_thresholds: null\n", "priority_thresholds"),
        ("match_strategy: [unclosed\n", "not valid YAML"),
        ("when: !!int secret-abc\n", "not valid YAML"),
        ("stack_keywords: {go: [golang]}\n", "repeated key stack_keywords at line"),
    ],
    ids=["thresholds", "thresholds-null", "bad-yaml", "bad-int-tag", "repeated-key"],
)
def test_main_refuses_a_bad_categories_file_with_one_line_and_exit_2(
    extra, reason, monkeypatch, tmp_path, capsys
):
    """A categories file that cannot be used stops the run before any output
    with one error line and exit code 2, not a traceback (#90)."""
    cats = tmp_path / "categories.yaml"
    default = Path("categories/default.yaml").read_text(encoding="utf-8")
    cats.write_text(f"{default}\n{extra}", encoding="utf-8")
    monkeypatch.setattr("gha_sec_feed_eval.cli.http_get", _stub_get_returning_fixture)
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    out = tmp_path / "out"
    assert main(["--output-dir", str(out), "--categories-file", str(cats)]) == 2
    assert not out.exists() or not any(out.iterdir())
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("error: categories file is not usable: ")
    assert reason in lines[0]


def test_main_prints_nothing_to_stderr_with_the_shipped_categories(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("gha_sec_feed_eval.cli.http_get", _stub_get_returning_fixture)
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    assert main(["--output-dir", str(tmp_path)]) == 0
    assert capsys.readouterr().err == ""


def test_main_overrides_feed_url_via_flag(monkeypatch, tmp_path):
    captured: list[str] = []

    def _capturing_get(url: str) -> bytes:
        captured.append(url)
        return _FIXTURE_BYTES

    monkeypatch.setattr("gha_sec_feed_eval.cli.http_get", _capturing_get)
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    main(
        [
            "--feed-url",
            "https://api.github.com/feed.jsonl",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert captured[0] == "https://api.github.com/feed.jsonl"


def test_main_returns_nonzero_on_schema_drift(monkeypatch, tmp_path):
    """A schema_version drift in the fetched feed must surface as a
    non-zero exit code rather than a silent empty output."""
    bad_feed = json.dumps(
        {
            **json.loads(_FIXTURE_BYTES.splitlines()[0]),
            "schema_version": "2.0.0",
        }
    ).encode("utf-8")
    monkeypatch.setattr("gha_sec_feed_eval.cli.http_get", lambda _u: bad_feed)
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    rc = main(
        [
            "--feed-url",
            "https://raw.githubusercontent.com/qte77/gha-sec-feed/main/data/feed.jsonl",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert rc != 0


def _feed_then(epss_answer):
    """A fetcher that serves one matching row without EPSS, then calls
    `epss_answer()` for the EPSS lookup."""
    row = {
        **json.loads(_FIXTURE_BYTES.splitlines()[0]),
        "epss": None,
        "refs": ["https://github.com/pydantic/pydantic"],
    }

    def _get(url: str) -> bytes:
        is_epss = urlparse(url).hostname == "api.first.org"
        return epss_answer() if is_epss else json.dumps(row).encode("utf-8")

    return _get


def _raise_fetch_error(*_args):
    raise HttpClientError("connection refused")


@pytest.mark.parametrize(
    ("fetcher", "reason"),
    [
        (_raise_fetch_error, "connection refused"),
        (_feed_then(_raise_fetch_error), "connection refused"),
        (lambda _url: b"\xff", "UTF-8"),
        (lambda _url: b"[]", "line 1"),
        (_feed_then(lambda: b"<html>busy</html>"), "non-JSON"),
        (_feed_then(lambda: b"\xff"), "non-JSON"),
        (_feed_then(lambda: b"[]"), "not a JSON object"),
        (_feed_then(lambda: b'{"status": "OK", "data": ["0.5"]}'), "epss field"),
        (_feed_then(lambda: b'{"status": "OK", "data": [{"epss": "nan"}]}'), "from 0 to 1"),
        (_feed_then(lambda: b'{"status": "OK", "data": [{"epss": "2"}]}'), "from 0 to 1"),
    ],
    ids=[
        "feed",
        "epss",
        "feed-not-utf8",
        "feed-line-not-an-object",
        "epss-not-json",
        "epss-not-utf8",
        "epss-not-an-object",
        "epss-entry-not-an-object",
        "epss-nan",
        "epss-out-of-range",
    ],
)
def test_main_reports_bad_download_and_returns_2(fetcher, reason, monkeypatch, tmp_path, capsys):
    """A failed or unreadable feed or EPSS answer ends with one clear
    line and exit code 2, no traceback and no partial output."""
    monkeypatch.setattr("gha_sec_feed_eval.cli.http_get", fetcher)
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    rc = main(["--output-dir", str(tmp_path)])
    assert rc == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ")
    assert reason in err
    assert list(tmp_path.iterdir()) == []


def test_main_stops_when_epss_lookups_share_more_than_five_minutes(monkeypatch, tmp_path, capsys):
    """The 5-minute EPSS budget is shared by all rows (#76): with each lookup
    taking 150 s, the third one is refused, the run ends with one clear line
    and exit code 2, and nothing is written."""
    clock = [1000.0]
    fake_time = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr("gha_sec_feed_eval.cli.time", fake_time)
    monkeypatch.setattr("gha_sec_feed_eval.enrich.epss.time", fake_time)
    base = {
        **json.loads(_FIXTURE_BYTES.splitlines()[0]),
        "epss": None,
        "refs": ["https://github.com/pydantic/pydantic"],
    }
    feed = "\n".join(json.dumps({**base, "id": f"CVE-2026-1000{n}"}) for n in range(3)).encode(
        "utf-8"
    )
    epss_requests: list[str] = []

    def _get(url: str) -> bytes:
        if urlparse(url).hostname != "api.first.org":
            return feed
        epss_requests.append(url)
        clock[0] += 150
        return b'{"status": "OK", "data": []}'

    monkeypatch.setattr("gha_sec_feed_eval.cli.http_get", _get)
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    rc = main(["--output-dir", str(tmp_path)])
    assert rc == 2
    assert len(epss_requests) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ")
    assert "EPSS lookups took more than 5 minutes" in err
    assert list(tmp_path.iterdir()) == []


def test_main_names_an_over_long_id_and_returns_2(monkeypatch, tmp_path, capsys):
    row = {**json.loads(_FIXTURE_BYTES.splitlines()[0]), "id": "A" * 201}
    monkeypatch.setattr(
        "gha_sec_feed_eval.cli.http_get", lambda _url: json.dumps(row).encode("utf-8")
    )
    rc = main(["--output-dir", str(tmp_path)])
    assert rc == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ")
    assert "id (string_too_long)" in err
    assert "A" * 201 not in err
    assert list(tmp_path.iterdir()) == []


def _feed_with_schema_version(version: str) -> bytes:
    return json.dumps({"schema_version": version}).encode("utf-8")


@pytest.mark.parametrize(
    "text",
    ["x\n::error::y", "x\r\u2028\x85::stop-commands::y", "x##[add-mask]y", "\x1b[31mx\u202e\x00"],
    ids=["newline", "other-line-ends", "command-inside-the-line", "terminal"],
)
@pytest.mark.parametrize("source", ["feed", "download"])
def test_main_prints_errors_as_one_line_without_runner_commands(
    source, text, monkeypatch, tmp_path, capsys
):
    """GitHub's runner acts on `::name::` at the start of a log line and on
    `##[name]` anywhere in it."""

    def _get(_url: str) -> bytes:
        if source == "feed":
            return _feed_with_schema_version(text)
        raise HttpClientError(text)

    monkeypatch.setattr("gha_sec_feed_eval.cli.http_get", _get)
    assert main(["--output-dir", str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ")
    assert err.endswith("\n")
    assert err[:-1].isprintable()
    assert "##[" not in err


def test_main_reports_an_unpaired_surrogate_in_the_feed_and_returns_2(
    monkeypatch, tmp_path, capsys
):
    """Such a row used to end in a traceback and exit code 1 (#76)."""
    row = json.loads(_FIXTURE_BYTES.decode("utf-8").split("\n")[0])
    row["description"] = "\ud800"
    feed = json.dumps(row).encode("utf-8")
    monkeypatch.setattr("gha_sec_feed_eval.cli.http_get", lambda _url: feed)
    assert main(["--output-dir", str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ")
    assert "line 1" in err
    assert list(tmp_path.iterdir()) == []


def test_main_help_does_not_crash(capsys):
    """`--help` exits with SystemExit(0) and prints usage to stdout."""
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    assert "feed-url" in captured.out


# MARK: --input-file (local-fixture path bypassing http_client)


def test_main_input_file_bypasses_http_client(monkeypatch, tmp_path):
    """`--input-file PATH` reads a local fixture instead of calling
    http_client. Required for `make smoke` to work without the producer
    ship (#6) and without a separate fixture-server harness."""

    def _fail_if_called(_url):
        raise AssertionError("http_get must not be called when --input-file is set")

    monkeypatch.setattr("gha_sec_feed_eval.cli.http_get", _fail_if_called)
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    rc = main(
        [
            "--input-file",
            str(_FIXTURE_PATH),
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert rc == 0
    assert (tmp_path / "priority.jsonl").exists()


def test_main_input_file_records_path_as_input_source(monkeypatch, tmp_path):
    """priority-meta.json's input_source field must reflect the actual
    input — the local file path, not the default feed URL — so audit
    trails are accurate."""
    monkeypatch.setattr(
        "gha_sec_feed_eval.cli.http_get",
        lambda _u: (_ for _ in ()).throw(AssertionError("not used")),
    )
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    main(
        [
            "--input-file",
            str(_FIXTURE_PATH),
            "--output-dir",
            str(tmp_path),
        ]
    )
    meta = json.loads((tmp_path / "priority-meta.json").read_text(encoding="utf-8"))
    assert meta["input_source"] == str(_FIXTURE_PATH)


def test_main_input_file_missing_returns_nonzero(monkeypatch, tmp_path):
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    rc = main(
        [
            "--input-file",
            str(tmp_path / "does-not-exist.jsonl"),
            "--output-dir",
            str(tmp_path / "out"),
        ]
    )
    assert rc != 0


def test_main_rejects_both_feed_url_and_input_file(monkeypatch, tmp_path):
    """--feed-url and --input-file are mutually exclusive — silently
    preferring one would mask operator confusion."""
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    with pytest.raises(SystemExit):
        main(
            [
                "--feed-url",
                "https://example.com/feed.jsonl",
                "--input-file",
                str(_FIXTURE_PATH),
                "--output-dir",
                str(tmp_path),
            ]
        )
