"""C1 JSONL loader — parse + validate already-fetched feed text.

HTTP fetching is the responsibility of `http_client.py`; this module
operates on a JSONL string. The accepted C1 schema versions are enforced
here: any other `schema_version` raises SchemaVersionError so the caller
stops loudly rather than silently shipping garbage downstream.
"""

from __future__ import annotations

import json

from pydantic import ValidationError

from gha_sec_feed_eval.models import SUPPORTED_C1_SCHEMA_VERSIONS, FeedRow


class LoaderError(Exception):
    """Base class for loader-emitted errors. Catch this for blanket handling."""


class SchemaVersionError(LoaderError):
    """C1 row drifted outside the supported schema-version set — stop and reconcile."""


def _is_blank(line: str) -> bool:
    return not line.strip()


def _parse_line(line: str, line_no: int) -> FeedRow:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError as exc:
        msg = f"line {line_no}: invalid JSON ({exc.msg})"
        raise LoaderError(msg) from exc

    if not isinstance(payload, dict):
        msg = f"line {line_no}: not a JSON object"
        raise LoaderError(msg)

    # JSON allows an unpaired surrogate escape such as `\ud800`; it is not
    # text, and writing it out later fails with a traceback.
    try:
        json.dumps(payload, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError as exc:
        msg = f"line {line_no}: unpaired surrogate escape, not valid Unicode text"
        raise LoaderError(msg) from exc

    observed_version = payload.get("schema_version")
    if observed_version not in SUPPORTED_C1_SCHEMA_VERSIONS:
        msg = (
            f"line {line_no}: schema_version {observed_version!r} drifted from"
            f" supported {SUPPORTED_C1_SCHEMA_VERSIONS!r}"
        )
        raise SchemaVersionError(msg)

    try:
        return FeedRow.model_validate(payload)
    except ValidationError as exc:
        msg = f"line {line_no}: FeedRow validation failed: {describe_validation_error(exc)}"
        raise LoaderError(msg) from exc


def describe_validation_error(exc: ValidationError) -> str:
    """Name the first failing fields and error types.

    Keys are cut short and values left out, since both come from outside.
    """
    errors = exc.errors(include_input=False, include_url=False)
    parts = [
        (".".join(str(part)[:40] for part in err["loc"]) or "top level") + f" ({err['type']})"
        for err in errors[:3]
    ]
    more = f", and {len(errors) - 3} more" if len(errors) > 3 else ""
    return ", ".join(parts) + more


def parse_feed(text: str) -> list[FeedRow]:
    """Parse a JSONL feed text into a list of FeedRow.

    Blank or whitespace-only lines are skipped. The first invalid line
    raises; subsequent lines are not parsed.
    """
    rows: list[FeedRow] = []
    # Not splitlines(): it also splits at characters such as U+2028, which
    # JSON allows inside a string. A `\r` before the `\n` is JSON whitespace.
    for line_no, raw_line in enumerate(text.split("\n"), start=1):
        if _is_blank(raw_line):
            continue
        rows.append(_parse_line(raw_line, line_no))
    return rows
