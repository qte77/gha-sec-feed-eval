"""C2 output writer — priority.jsonl + priority-meta.json + REPORT.md.

`write_outputs(rows, output_dir, *, input_source, categories_used,
last_run=None, malware=())` is the single orchestrator. Phase 2c (#4) polishes
the REPORT.md sections; this module ships the basic structure so
downstream CI + consumer wiring lands in 2b.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from gha_sec_feed_eval.models import Meta
from gha_sec_feed_eval.text import visible

if TYPE_CHECKING:
    from collections.abc import Iterable

    from gha_sec_feed_eval.models import FeedRow, PriorityRow

_PRIORITY_JSONL = "priority.jsonl"
_PRIORITY_META = "priority-meta.json"
_REPORT_MD = "REPORT.md"
_MAX_ROWS_PER_BUCKET = 50
# Per malware row in REPORT.md; priority-meta.json keeps every entry whole.
_MAX_VENDORS_SHOWN = 5
_MAX_VENDOR_LENGTH = 64
_PLAIN_ID = re.compile(r"[A-Za-z0-9-]+")
# GitHub's advisory id format: three groups of four from this alphabet.
_GHSA_ID = re.compile(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}")

# Canonical ATT&CK technique names — mirrors the IDs present in vendor/attack-stix.json.
# Keep this in lockstep with the vendored mappings: refresh runbook
# (docs/refresh-vendored-data.md) covers the procedure.
_TECHNIQUE_NAMES: dict[str, str] = {
    "T1190": "Exploit Public-Facing Application",
    "T1078.004": "Valid Accounts: Cloud Accounts",
    "T1059": "Command and Scripting Interpreter",
    "T1203": "Exploitation for Client Execution",
    "T1195.001": "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
    "T1611": "Escape to Host",
    "T1068": "Exploitation for Privilege Escalation",
    "T1187": "Forced Authentication",
    "T1505.003": "Server Software Component: Web Shell",
}


def build_meta(
    rows: Iterable[PriorityRow],
    *,
    input_source: str,
    categories_used: str,
    last_run: datetime,
    malware: Iterable[FeedRow] = (),
) -> Meta:
    """Aggregate per-row PriorityCategory + Source counts into a Meta envelope.

    `malware` rows are listed as they are and left out of the counts.
    """
    materialised = list(rows)
    by_category = Counter(row.priority_category.value for row in materialised)
    by_source = Counter(row.source.value for row in materialised)
    return Meta(
        schema_version="2.2.0",
        input_source=input_source,
        last_run=last_run,
        total=len(materialised),
        by_category=dict(by_category),
        by_source=dict(by_source),
        categories_used=categories_used,
        malware=list(malware),
    )


def _write_jsonl(rows: list[PriorityRow], path: Path) -> None:
    lines = [row.model_dump_json() for row in rows]
    payload = "\n".join(lines)
    if lines:
        payload += "\n"
    path.write_text(payload, encoding="utf-8")


def _write_meta_json(meta: Meta, path: Path) -> None:
    path.write_text(meta.model_dump_json(indent=2), encoding="utf-8")


def _bucket_rows(rows: list[PriorityRow]) -> dict[str, list[PriorityRow]]:
    buckets: dict[str, list[PriorityRow]] = {
        "act_now": [],
        "this_week": [],
        "monitor": [],
    }
    for row in rows:
        buckets[row.priority_category.value].append(row)
    return buckets


def _id_cell(row_id: str) -> str:
    """Return the id for a table cell, without any effect as Markdown.

    The feed sets no format for ids. One that is not just letters, digits
    and hyphens becomes a code span, where links, HTML and @names do nothing.
    """
    if _PLAIN_ID.fullmatch(row_id):
        return row_id
    return f"`{visible(row_id, also='`|' + chr(92))}`"


def _render_bucket_section(title: str, rows: list[PriorityRow]) -> str:
    total = len(rows)
    body = [f"## {title} ({total})", ""]
    if not rows:
        body.append("_No CVEs in this bucket._")
        body.append("")
        return "\n".join(body)
    body.append("| Score | CVE | CVSS | Source | ATT&CK |")
    body.append("|---|---|---|---|---|")
    for row in rows[:_MAX_ROWS_PER_BUCKET]:
        techniques = ", ".join(row.attack_techniques) or "—"
        cvss = "—" if row.cvss is None else f"{row.cvss:.1f}"
        body.append(
            f"| {row.priority_score} | {_id_cell(row.id)} | {cvss}"
            f" | {row.source.value} | {techniques} |"
        )
    if total > _MAX_ROWS_PER_BUCKET:
        body.append("")
        body.append(
            f"_Showing {_MAX_ROWS_PER_BUCKET} of {total} — see"
            f" [`priority.jsonl`](priority.jsonl) for the full list._"
        )
    body.append("")
    return "\n".join(body)


def _advisory_cell(row_id: str) -> str:
    """Link a well-formed GHSA id to its GitHub advisory page.

    The link is built from the id alone; links in the feed's `refs` are
    never shown. Any other id is plain text, as in the buckets.
    """
    if _GHSA_ID.fullmatch(row_id):
        return f"[{row_id}](https://github.com/advisories/{row_id})"
    return _id_cell(row_id)


def _vendor_span(name: str) -> str:
    """Show one `vendors` entry as a code span, cut to `_MAX_VENDOR_LENGTH`.

    Surrounding whitespace is dropped and the length is counted before
    escaping. The cut mark sits outside the span, so it does not read as
    part of the name.
    """
    name = name.strip()
    mark = "…" if len(name) > _MAX_VENDOR_LENGTH else ""
    return f"`{visible(name[:_MAX_VENDOR_LENGTH], also='`|' + chr(92))}`{mark}"


def _vendors_cell(names: list[str]) -> str:
    """Show the first `_MAX_VENDORS_SHOWN` non-blank `vendors` entries and count the rest."""
    shown = [name for name in names if name.strip()]
    spans = [_vendor_span(name) for name in shown[:_MAX_VENDORS_SHOWN]]
    if len(shown) > _MAX_VENDORS_SHOWN:
        spans.append(f"and {len(shown) - _MAX_VENDORS_SHOWN} more")
    return ", ".join(spans) or "—"


def _render_malware_section(rows: list[FeedRow]) -> str:
    total = len(rows)
    body = [f"## Malware advisories ({total})", ""]
    if not rows:
        body.append("_No malware advisories._")
        body.append("")
        return "\n".join(body)
    body.append("| Advisory | Vendors | Published |")
    body.append("|---|---|---|")
    newest_first = sorted(rows, key=lambda row: row.published, reverse=True)
    for row in newest_first[:_MAX_ROWS_PER_BUCKET]:
        body.append(
            f"| {_advisory_cell(row.id)} | {_vendors_cell(row.vendors)}"
            f" | {row.published.date().isoformat()} |"
        )
    if total > _MAX_ROWS_PER_BUCKET:
        body.append("")
        body.append(
            f"_Showing the newest {_MAX_ROWS_PER_BUCKET} of {total} — see the `malware`"
            f" list in [`priority-meta.json`](priority-meta.json) for all of them._"
        )
    body.append("")
    return "\n".join(body)


_METHODOLOGY_SECTION = (
    "## Methodology\n"
    "\n"
    "Priority scores follow the locked 0-10 formula in"
    " [docs/scoring.md](../docs/scoring.md). Formula shape adapted from"
    " [cve-sentry](https://github.com/jcastanedacano/cve-sentry)'s"
    " Sentry Priority Score; implementation is original.\n"
)


def _render_by_source(rows: list[PriorityRow]) -> str:
    counts = Counter(row.source.value for row in rows)
    body = ["## By source", ""]
    if not counts:
        body.append("_No rows._")
        body.append("")
        return "\n".join(body)
    body.append("| Source | Count |")
    body.append("|---|---|")
    for source_slug, count in counts.most_common():
        body.append(f"| {source_slug} | {count} |")
    body.append("")
    return "\n".join(body)


def _render_top_attack_techniques(rows: list[PriorityRow]) -> str:
    counts = Counter(technique for row in rows for technique in row.attack_techniques)
    body = ["## Top ATT&CK techniques", ""]
    if not counts:
        body.append("_No ATT&CK techniques enriched._")
        body.append("")
        return "\n".join(body)
    body.append("| Technique | Count | Name |")
    body.append("|---|---|---|")
    for technique_id, count in counts.most_common():
        name = _TECHNIQUE_NAMES.get(technique_id, "—")
        body.append(f"| {technique_id} | {count} | {name} |")
    body.append("")
    return "\n".join(body)


def _render_report(rows: list[PriorityRow], meta: Meta) -> str:
    buckets = _bucket_rows(rows)
    frontmatter = f"---\ntitle: Priority Report\nupdated: {meta.last_run.isoformat()}\n---\n\n"
    sections = [
        f"# Priority Report ({meta.total} total)\n",
        f"Input: `{meta.input_source}` · Categories: `{meta.categories_used}`\n",
        _render_bucket_section("Act-Now", buckets["act_now"]),
        _render_bucket_section("This-Week", buckets["this_week"]),
        _render_bucket_section("Monitor", buckets["monitor"]),
        _render_malware_section(meta.malware),
        _render_top_attack_techniques(rows),
        _render_by_source(rows),
        _METHODOLOGY_SECTION,
    ]
    return frontmatter + "\n".join(sections)


def _write_report(rows: list[PriorityRow], meta: Meta, path: Path) -> None:
    path.write_text(_render_report(rows, meta), encoding="utf-8")


def write_outputs(
    rows: Iterable[PriorityRow],
    output_dir: str | Path,
    *,
    input_source: str,
    categories_used: str,
    last_run: datetime | None = None,
    malware: Iterable[FeedRow] = (),
) -> Meta:
    """Write priority.jsonl + priority-meta.json + REPORT.md into `output_dir`.

    `malware` rows go only into the meta `malware` list and their own
    REPORT.md section; they are not scored and not in priority.jsonl.

    Returns the Meta envelope written (so callers don't recompute counts).
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    materialised = list(rows)
    when = last_run if last_run is not None else datetime.now(UTC)
    meta = build_meta(
        materialised,
        input_source=input_source,
        categories_used=categories_used,
        last_run=when,
        malware=malware,
    )

    _write_jsonl(materialised, out / _PRIORITY_JSONL)
    _write_meta_json(meta, out / _PRIORITY_META)
    _write_report(materialised, meta, out / _REPORT_MD)
    return meta
