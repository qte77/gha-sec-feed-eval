"""EPSS enrichment — return the score to use for a FeedRow.

If the C1 row already carries `epss`, use it (no network call). If
`GSFE_OFFLINE=1` is set, return None. Otherwise fetch from
[api.first.org](https://www.first.org/epss/).

The fetcher is dependency-injected so unit tests stay hermetic; the live
boundary is exercised under `@pytest.mark.network` and uses
`http_client.get` (which enforces the allowlist + offline guard).
"""

from __future__ import annotations

import json
import os
import time
from typing import TYPE_CHECKING
from urllib.parse import quote

if TYPE_CHECKING:
    from collections.abc import Callable

    from gha_sec_feed_eval.models import FeedRow

_EPSS_API_URL = "https://api.first.org/data/v1/epss"
_OFFLINE_ENV_VAR = "GSFE_OFFLINE"
_OFFLINE_TRUTHY = frozenset({"1", "true", "yes"})
# Total time for EPSS lookups in one run (#76). Each request may take 30 s per
# read, so a wide category file and a slow API would otherwise run until the
# job stops.
EPSS_LOOKUP_BUDGET_S = 300


class EpssFetchError(Exception):
    """Live EPSS fetch returned an unexpected payload."""


def _offline_mode_enabled() -> bool:
    return os.environ.get(_OFFLINE_ENV_VAR, "").strip().lower() in _OFFLINE_TRUTHY


def _build_url(cve_id: str) -> str:
    return f"{_EPSS_API_URL}?cve={quote(cve_id, safe='')}"


def _parse_score(body: bytes, row_id: str) -> float | None:
    try:
        envelope = json.loads(body)
    except ValueError as exc:  # invalid JSON or invalid UTF-8
        msg = f"EPSS API returned non-JSON payload: {exc}"
        raise EpssFetchError(msg) from exc

    if not isinstance(envelope, dict):
        msg = "EPSS API payload is not a JSON object"
        raise EpssFetchError(msg)

    if envelope.get("status") != "OK":
        msg = f"EPSS API status not OK: {envelope.get('status')!r}"
        raise EpssFetchError(msg)

    data = envelope.get("data", [])
    if not data:
        return None

    try:
        value = data[0]["epss"]
        score = float(value)
    except (LookupError, TypeError, ValueError, OverflowError) as exc:
        msg = f"EPSS answer for {row_id} has no numeric epss field: {exc!r}"
        raise EpssFetchError(msg) from exc
    # `not 0 <= x <= 1` also catches nan; a JSON boolean is not a score.
    if isinstance(value, bool) or not 0.0 <= score <= 1.0:
        msg = f"EPSS score for {row_id} is not a number from 0 to 1: {value!r}"
        raise EpssFetchError(msg)
    return score


def resolve_epss(
    row: FeedRow,
    *,
    http_get: Callable[[str], bytes],
    deadline: float | None = None,
) -> float | None:
    """Return the EPSS score to use for `row` (preserves None for missing).

    `deadline` is a `time.monotonic()` value; once it has passed, a row that
    needs a request raises `EpssFetchError` instead of starting one.
    """
    if row.epss is not None:
        return row.epss
    if _offline_mode_enabled():
        return None
    if deadline is not None and time.monotonic() >= deadline:
        msg = f"EPSS lookups took more than {EPSS_LOOKUP_BUDGET_S // 60} minutes in total; stopping"
        raise EpssFetchError(msg)
    body = http_get(_build_url(row.id))
    return _parse_score(body, row.id)
