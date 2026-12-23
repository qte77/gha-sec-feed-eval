"""End-to-end orchestrator + argparse entry point.

`run(settings, *, http_get)` is the dependency-injectable pipeline.
`main(argv)` is the argparse adapter — keeps the orchestration testable
in isolation while the argparse pathway has its own coverage.
"""

from __future__ import annotations

import argparse
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from gha_sec_feed_eval.config import AppSettings
from gha_sec_feed_eval.enrich.attack import AttackMapping, load_attack_mapping
from gha_sec_feed_eval.enrich.d3fend import D3fendMapping, load_d3fend_mapping
from gha_sec_feed_eval.enrich.epss import (
    EPSS_LOOKUP_BUDGET_S,
    EpssFetchError,
    resolve_epss,
)
from gha_sec_feed_eval.filter import load_categories, matched_categories, matched_keywords
from gha_sec_feed_eval.http_client import HttpClientError, display_url
from gha_sec_feed_eval.http_client import get as http_get
from gha_sec_feed_eval.loader import LoaderError, parse_feed
from gha_sec_feed_eval.models import FeedRow, PriorityRow, Source
from gha_sec_feed_eval.scoring import priority_category, priority_score
from gha_sec_feed_eval.text import visible
from gha_sec_feed_eval.writer import write_outputs

if TYPE_CHECKING:
    from collections.abc import Callable


def _enrich_row(
    row: FeedRow,
    *,
    matches: list[str],
    keywords: list[str],
    attack: AttackMapping,
    d3fend: D3fendMapping,
    epss: float | None,
    now: datetime,
) -> PriorityRow:
    techniques = attack.lookup(row.id)
    countermeasures: list[str] = []
    for tid in techniques:
        for cm in d3fend.lookup(tid):
            if cm not in countermeasures:
                countermeasures.append(cm)
    score_row = row.model_copy(update={"epss": epss})
    score = priority_score(score_row, now=now)
    return PriorityRow.model_validate(
        {
            **row.model_dump(mode="json"),
            "epss": epss,
            "priority_score": score,
            "priority_category": priority_category(score).value,
            "attack_techniques": techniques,
            "d3fend_countermeasures": countermeasures,
            "matched_categories": matches,
            "matched_keywords": keywords,
        }
    )


def run(
    settings: AppSettings,
    *,
    http_get: Callable[[str], bytes],
    input_file: Path | None = None,
) -> None:
    """Execute the C1 → C2 pipeline using `settings` + injected fetcher.

    When `input_file` is provided, the C1 feed is read from disk instead
    of fetched via `http_get`. The local-fixture path is used by
    `make smoke` so the dev loop doesn't require a live producer (see #6).
    """
    if input_file is not None:
        feed_bytes = input_file.read_bytes()
        input_source = str(input_file)
    else:
        feed_bytes = http_get(settings.feed_url)
        input_source = display_url(settings.feed_url)
    try:
        feed_text = feed_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        msg = f"feed is not valid UTF-8: {exc}"
        raise LoaderError(msg) from exc
    rows = parse_feed(feed_text)

    categories = load_categories(settings.categories_file)
    if "priority_thresholds" in categories.model_fields_set:
        _print_warning(_PRIORITY_THRESHOLDS_DEPRECATED)
    attack = load_attack_mapping(settings.attack_data_path)
    d3fend = load_d3fend_mapping(settings.d3fend_data_path)

    now = datetime.now(UTC)
    epss_deadline = time.monotonic() + EPSS_LOOKUP_BUDGET_S
    output: list[PriorityRow] = []
    malware: list[FeedRow] = []
    for row in rows:
        if row.source is Source.ghsa_malware:
            malware.append(row)
            continue
        matches = matched_categories(row, categories)
        if not matches:
            continue
        keywords = matched_keywords(row, categories)
        epss = resolve_epss(row, http_get=http_get, deadline=epss_deadline)
        output.append(
            _enrich_row(
                row,
                matches=matches,
                keywords=keywords,
                attack=attack,
                d3fend=d3fend,
                epss=epss,
                now=now,
            )
        )

    write_outputs(
        output,
        output_dir=settings.data_dir,
        input_source=input_source,
        categories_used=str(settings.categories_file),
        last_run=now,
        malware=malware,
    )


def _build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gha_sec_feed_eval",
        description="Evaluate a gha-sec-feed C1 JSONL feed.",
    )
    # `--feed-url` (HTTP-fetched) vs `--input-file` (read locally) are
    # mutually exclusive — silently preferring one would hide operator
    # confusion.
    source = p.add_mutually_exclusive_group()
    source.add_argument("--feed-url", help="C1 source URL (overrides GSFE_FEED_URL)")
    source.add_argument(
        "--input-file",
        type=Path,
        help="Read C1 JSONL from a local file instead of fetching (local dev / `make smoke`)",
    )
    p.add_argument(
        "--output-dir",
        type=Path,
        help="Where to write priority.jsonl / -meta / REPORT.md (overrides GSFE_DATA_DIR)",
    )
    p.add_argument(
        "--categories-file",
        type=Path,
        help="Categories override YAML (overrides GSFE_CATEGORIES_FILE)",
    )
    return p


def _settings_from_args(args: argparse.Namespace) -> AppSettings:
    overrides: dict = {}
    if args.feed_url is not None:
        overrides["feed_url"] = args.feed_url
    if args.output_dir is not None:
        overrides["data_dir"] = args.output_dir
    if args.categories_file is not None:
        overrides["categories_file"] = args.categories_file
    return AppSettings(**overrides)


def _print_error(message: str) -> None:
    """Print one line that GitHub's runner does not read as a command.

    The message can quote the feed or a server's answer. The runner acts on
    `::name::` at the start of a line and on `##[name]` anywhere in one.
    """
    line = visible(message).replace("##[", r"##\u{5b}")
    print(f"error: {line}", file=sys.stderr)


_PRIORITY_THRESHOLDS_DEPRECATED = (
    "the categories file sets priority_thresholds, which is deprecated and ignored; "
    "remove it, a later release will reject it"
)


def _print_warning(message: str) -> None:
    """Print a constant warning as a plain line and as a runner annotation.

    Only for fixed text: unlike `_print_error`, nothing is escaped.
    """
    print(f"warning: {message}", file=sys.stderr)
    print(f"::warning::{message}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    """Entry point for argparse — returns a Unix exit code."""
    args = _build_argparser().parse_args(argv)
    settings = _settings_from_args(args)
    try:
        run(settings, http_get=http_get, input_file=args.input_file)
    except LoaderError as exc:
        _print_error(f"feed loader failed: {exc}")
        return 2
    except (HttpClientError, EpssFetchError) as exc:
        _print_error(f"download failed: {exc}")
        return 2
    except FileNotFoundError as exc:
        _print_error(f"input file not found: {exc}")
        return 2
    return 0
