"""Red-phase tests for `gha_sec_feed_eval.scoring`.

Locked 0-10 priority formula adapted from cve-sentry's Sentry Priority
Score. Phase 2b — module 2. See `docs/scoring.md` for the canonical
spec.

Component sums (each capped at +2.0):

* KEV +2.0
* Active exploit +2.0 (heuristic on kev, source + refs)
* EPSS up to +2.0  (= epss * 2.0)
* Recency up to +2.0  (= min(2, max(0, 2 - (days_old / 7) * 2)))
* CVSS >= 9.0 +2.0

Final score = min(sum, 10.0), rounded to 2 decimals. Bucketing:
act_now >= 8.0, this_week >= 5.0, monitor below.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from gha_sec_feed_eval.models import FeedRow, PriorityCategory, Source
from gha_sec_feed_eval.scoring import has_active_exploit, priority_category, priority_score

NOW = datetime(2026, 5, 31, 0, 0, tzinfo=UTC)
# Default `published` is older than the recency window so the recency
# component contributes 0 — keeps component-isolation tests honest.
# Tests that exercise recency explicitly override `published`.
_DEFAULT_OLD_PUBLISHED = (NOW - timedelta(days=30)).isoformat()


def _row(**overrides) -> FeedRow:
    base = {
        "id": "CVE-2026-12345",
        "source": "nvd",
        "published": _DEFAULT_OLD_PUBLISHED,
        "severity": "critical",
        "cvss": 9.8,
        "epss": 0.87,
        "kev": True,
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2026-12345"],
        "schema_version": "1.0.0",
    }
    base.update(overrides)
    return FeedRow.model_validate(base)


# MARK: brief-mandated floor


@pytest.mark.parametrize("source", list(Source))
def test_sanity_floor_holds_for_every_source(source: Source):
    """The floor exactly as docs/scoring.md states it: CVSS 10, KEV true, EPSS
    null, 0 days old must score >= 8.0. Stop-and-ask trigger if it ever fails.
    The producer keeps the `kev` flag when it merges a KEV entry into a row of
    another source, so the floor must not depend on `source`."""
    row = _row(cvss=10.0, kev=True, source=source, epss=None, published=NOW.isoformat())
    score = priority_score(row, now=NOW)
    assert score >= 8.0
    assert priority_category(score) == PriorityCategory.act_now


def test_floor_holds_on_the_publication_day_only():
    """Decision of 2026-12-31 (#111): the floor is not extended. The same row
    one day after publication scores 7.71 and leaves act_now."""
    published = (NOW - timedelta(days=1)).isoformat()
    row = _row(cvss=10.0, kev=True, epss=None, published=published)
    score = priority_score(row, now=NOW)
    assert score == 7.71
    assert priority_category(score) == PriorityCategory.this_week


@pytest.mark.parametrize(
    ("cvss", "epss", "expected"),
    [(None, None, 6.0), (None, 0.5, 7.0), (10.0, 0.95, 9.9)],
)
def test_cisa_kev_rows_keep_their_score(cvss: float | None, epss: float | None, expected: float):
    """Rows from the KEV catalogue itself got +2.0 for KEV and +2.0 for active
    exploitation before C2 1.2.0 too, so their score is unchanged."""
    row = _row(source="cisa-kev", kev=True, cvss=cvss, epss=epss, published=NOW.isoformat())
    assert priority_score(row, now=NOW) == pytest.approx(expected, abs=0.01)


# MARK: component scoring (KEV / active-exploit / EPSS / recency / CVSS>=9)


def test_kev_true_contributes_4_points():
    """+2 for the KEV listing and +2 because KEV means observed exploitation."""
    row_kev = _row(kev=True, epss=0.0, cvss=0.0)
    row_no_kev = _row(kev=False, epss=0.0, cvss=0.0)
    delta = priority_score(row_kev, now=NOW) - priority_score(row_no_kev, now=NOW)
    assert delta == pytest.approx(4.0, abs=0.01)


def test_cvss_at_9_contributes_2_points():
    row_critical = _row(cvss=9.0, kev=False, epss=0.0)
    row_below = _row(cvss=8.9, kev=False, epss=0.0)
    delta = priority_score(row_critical, now=NOW) - priority_score(row_below, now=NOW)
    assert delta == pytest.approx(2.0, abs=0.01)


def test_cvss_at_10_still_contributes_2_points():
    """CVSS 10 should add exactly the critical bump (not double-count)."""
    row_10 = _row(cvss=10.0, kev=False, epss=0.0)
    row_9 = _row(cvss=9.0, kev=False, epss=0.0)
    assert priority_score(row_10, now=NOW) == priority_score(row_9, now=NOW)


def test_cvss_null_contributes_0():
    """Missing cvss is treated as no contribution to score."""
    row = _row(cvss=None, kev=False, epss=0.0)
    assert priority_score(row, now=NOW) == pytest.approx(0.0, abs=0.01)


@pytest.mark.parametrize(
    ("epss", "expected_component"),
    [(0.0, 0.0), (0.25, 0.5), (0.5, 1.0), (0.87, 1.74), (1.0, 2.0)],
)
def test_epss_contributes_epss_times_2(epss: float, expected_component: float):
    row = _row(epss=epss, kev=False, cvss=0.0)
    assert priority_score(row, now=NOW) == pytest.approx(expected_component, abs=0.01)


def test_epss_null_contributes_0():
    row = _row(epss=None, kev=False, cvss=0.0)
    assert priority_score(row, now=NOW) == 0.0


@pytest.mark.parametrize(
    ("days_old", "expected_recency"),
    [(0, 2.0), (1, 2.0 - 2.0 / 7), (3, 2.0 - 6.0 / 7), (7, 0.0), (14, 0.0)],
)
def test_recency_decays_linearly_over_7_days_then_floors(days_old: int, expected_recency: float):
    published = NOW - timedelta(days=days_old)
    row = _row(published=published.isoformat(), kev=False, epss=0.0, cvss=0.0)
    assert priority_score(row, now=NOW) == pytest.approx(expected_recency, abs=0.01)


@pytest.mark.parametrize(
    "ahead",
    [timedelta(seconds=1), timedelta(days=2), timedelta(days=30)],
)
def test_future_published_scores_like_today(ahead: timedelta):
    """A row dated in the future (clock skew, bad data) gets the same
    recency bump as a row published now: at most 2.0, never more (#66).
    One second ahead guards the `.days` floor, which gives -1 there."""
    row = _row(published=(NOW + ahead).isoformat(), kev=False, epss=0.0, cvss=0.0)
    today_row = _row(published=NOW.isoformat(), kev=False, epss=0.0, cvss=0.0)
    assert priority_score(row, now=NOW) == priority_score(today_row, now=NOW) == 2.0


def test_future_dated_row_does_not_reach_act_now():
    """The #66 example: 30 days ahead, CVSS 5, no KEV, EPSS 0 used to score
    10.0 and land in act_now; capped, it scores 2.0 and stays in monitor."""
    row = _row(
        published=(NOW + timedelta(days=30)).isoformat(),
        kev=False,
        epss=0.0,
        cvss=5.0,
    )
    score = priority_score(row, now=NOW)
    assert score == 2.0
    assert priority_category(score) is PriorityCategory.monitor


# MARK: capping + rounding


def test_score_clamps_to_10():
    """Sum of all bumps would be 10 even before any future tweaks; verify cap."""
    row = _row(
        cvss=10.0,
        kev=True,
        epss=1.0,
        source="cisa-kev",
        published=NOW.isoformat(),
        refs=["https://exploit-db.com/exploits/42"],
    )
    assert priority_score(row, now=NOW) <= 10.0


def test_score_rounded_to_2_decimals():
    """Output is rounded to 2 decimals — formula uses epss=0.876 to force a
    third decimal in the raw value."""
    row = _row(epss=0.876, kev=False, cvss=0.0)
    score = priority_score(row, now=NOW)
    assert score == round(score, 2)


def test_score_never_negative():
    """All component contributions are non-negative, so total >= 0."""
    old = NOW - timedelta(days=365)
    row = _row(cvss=None, epss=None, kev=False, published=old.isoformat())
    assert priority_score(row, now=NOW) >= 0.0


# MARK: has_active_exploit heuristic


def test_active_exploit_when_source_is_cisa_kev():
    row = _row(source="cisa-kev", kev=False, refs=["https://example.com/advisory"])
    assert has_active_exploit(row) is True


@pytest.mark.parametrize(
    "url",
    [
        "https://www.exploit-db.com/exploits/42",
        "https://packetstormsecurity.com/files/12345/foo.html",
        "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/x.rb",
    ],
)
def test_active_exploit_when_ref_host_matches_known_exploit_repo(url: str):
    row = _row(source="nvd", kev=False, refs=[url])
    assert has_active_exploit(row) is True


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/poc/2026-12345",
        "https://example.com/CVE-2026-12345/exploit",
    ],
)
def test_active_exploit_when_ref_path_signals_poc_or_exploit(url: str):
    row = _row(source="nvd", kev=False, refs=[url])
    assert has_active_exploit(row) is True


def test_no_active_exploit_for_advisory_only_refs():
    row = _row(
        source="nvd",
        kev=False,
        refs=[
            "https://nvd.nist.gov/vuln/detail/CVE-2026-12345",
            "https://www.cve.org/CVERecord?id=CVE-2026-12345",
        ],
    )
    assert has_active_exploit(row) is False


def test_no_active_exploit_for_empty_refs():
    row = _row(source="nvd", kev=False, refs=[])
    assert has_active_exploit(row) is False


def test_active_exploit_contributes_2_points():
    row_exploit = _row(
        source="cisa-kev", kev=False, cvss=0.0, epss=0.0, published=NOW.isoformat(), refs=[]
    )
    row_no_exploit = _row(
        source="nvd", kev=False, cvss=0.0, epss=0.0, published=NOW.isoformat(), refs=[]
    )
    delta = priority_score(row_exploit, now=NOW) - priority_score(row_no_exploit, now=NOW)
    assert delta == pytest.approx(2.0, abs=0.01)


# MARK: bucketing


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (10.0, PriorityCategory.act_now),
        (8.0, PriorityCategory.act_now),
        (7.99, PriorityCategory.this_week),
        (5.0, PriorityCategory.this_week),
        (4.99, PriorityCategory.monitor),
        (0.0, PriorityCategory.monitor),
    ],
)
def test_priority_category_thresholds(score: float, expected: PriorityCategory):
    assert priority_category(score) == expected


# MARK: property tests


def _hypothesis_row(cvss: float | None, epss: float | None, kev: bool, days_old: int) -> FeedRow:
    published = NOW - timedelta(days=days_old)
    return _row(
        cvss=cvss,
        epss=epss,
        kev=kev,
        published=published.isoformat(),
        source="nvd",
        refs=[],
    )


@settings(max_examples=100, deadline=None)
@given(
    cvss=st.one_of(st.none(), st.floats(min_value=0.0, max_value=10.0)),
    epss=st.one_of(st.none(), st.floats(min_value=0.0, max_value=1.0)),
    days_old=st.integers(min_value=0, max_value=365),
)
def test_property_score_always_in_0_to_10(cvss: float | None, epss: float | None, days_old: int):
    """For any valid input combo, the score never exceeds [0, 10]."""
    row_kev = _hypothesis_row(cvss=cvss, epss=epss, kev=True, days_old=days_old)
    row_no_kev = _hypothesis_row(cvss=cvss, epss=epss, kev=False, days_old=days_old)
    for score in (priority_score(row_kev, now=NOW), priority_score(row_no_kev, now=NOW)):
        assert 0.0 <= score <= 10.0


@settings(max_examples=100, deadline=None)
@given(
    cvss=st.one_of(st.none(), st.floats(min_value=0.0, max_value=10.0)),
    epss=st.one_of(st.none(), st.floats(min_value=0.0, max_value=1.0)),
    days_old=st.integers(min_value=0, max_value=365),
)
def test_property_kev_never_decreases_score(cvss: float | None, epss: float | None, days_old: int):
    """Monotonicity: setting kev=True can only raise the score (or equal,
    after the clamp at 10)."""
    row_no_kev = _hypothesis_row(cvss=cvss, epss=epss, kev=False, days_old=days_old)
    row_kev = _hypothesis_row(cvss=cvss, epss=epss, kev=True, days_old=days_old)
    assert priority_score(row_kev, now=NOW) >= priority_score(row_no_kev, now=NOW)
