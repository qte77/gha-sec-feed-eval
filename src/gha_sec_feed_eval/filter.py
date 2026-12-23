"""Category filter — load YAML config + match each row's refs and vendors.

A row that matches no ecosystem yields an empty `matched_categories` list
and is dropped from the C2 output by the caller. See `docs/categories.md`
for the file shape + override semantics.

Match semantics:

* `stack_keywords`: case-insensitive substring match against `refs[*]`,
  and whole-word match against `vendors[*]` (so `uv` does not match
  `uvicorn`).
* `vendor_keywords`: whole-word match against `vendors[*]` only. For names
  such as `github` that would hit almost every ref URL.
* Wildcard `*` is supported only at the END of a keyword token; the
  preceding text must appear in the URL, or start a word in the vendor
  name. (Wildcards anywhere else would invite regex-style surprise — keep
  KISS.)
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from gha_sec_feed_eval.loader import describe_validation_error

if TYPE_CHECKING:
    from gha_sec_feed_eval.models import FeedRow

_WILDCARD_SUFFIX = "*"


class CategoriesConfig(BaseModel):
    """Loaded `categories.yaml` (default or consumer override)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    stack_keywords: Annotated[dict[str, list[str]], Field(min_length=1)]
    vendor_keywords: dict[str, list[str]] = {}
    match_strategy: Literal["keyword-in-refs-or-affected-products"]


class CategoriesError(ValueError):
    """The categories file is not text, not YAML, or not a valid config."""


class _RepeatedKeyError(yaml.YAMLError):
    """A mapping in the categories file names the same key twice."""

    def __init__(self, key: str, mark: yaml.Mark) -> None:
        super().__init__(key)
        self.key = key
        self.mark = mark


_MERGE_TAG = "tag:yaml.org,2002:merge"
_VALUE_TAG = "tag:yaml.org,2002:value"
_MERGE_KEY = object()


class _UniqueKeyLoader(yaml.SafeLoader):
    """`SafeLoader` that refuses a repeated key in any mapping.

    PyYAML keeps the last of two equal keys, so a second block would replace
    the first without a word. The check runs in `flatten_mapping`, which
    PyYAML calls for every mapping and every merge source, once per node and
    before merging rewrites the node: an explicit key may still override a
    merged one. Keys that are not scalars are left to PyYAML, which refuses
    them as unhashable.
    """

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._checked: set[yaml.Node] = set()

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        if node not in self._checked:
            self._checked.add(node)
            seen: set[object] = set()
            for key_node, _ in node.value:
                if isinstance(key_node, yaml.ScalarNode):
                    self._check_key(key_node, seen)
        super().flatten_mapping(node)

    def _check_key(self, key_node: yaml.ScalarNode, seen: set[object]) -> None:
        if key_node.tag == _MERGE_TAG:
            key = _MERGE_KEY
        elif key_node.tag == _VALUE_TAG:
            key = key_node.value  # `=`; PyYAML makes it a plain string later
        else:
            key = self.construct_object(key_node)
        if key in seen:
            raise _RepeatedKeyError(key_node.value[:40], key_node.start_mark)
        seen.add(key)


def _load_yaml(text: str) -> object:
    """Parse one YAML document as `yaml.safe_load` does, refusing repeated keys."""
    loader = _UniqueKeyLoader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def load_categories(path: str | Path) -> CategoriesConfig:
    """Read a YAML file and parse into `CategoriesConfig`.

    Raises `CategoriesError` naming the cause but no value from the file; a
    missing file still raises `FileNotFoundError`.
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        raise
    except UnicodeDecodeError as exc:
        msg = "not valid UTF-8"
        raise CategoriesError(msg) from exc
    except OSError as exc:
        msg = f"cannot be read ({exc.strerror})"
        raise CategoriesError(msg) from exc
    try:
        data = _load_yaml(text)
    except _RepeatedKeyError as exc:
        msg = f"repeated key {exc.key} at line {exc.mark.line + 1}, column {exc.mark.column + 1}"
        raise CategoriesError(msg) from exc
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        msg = f"not valid YAML{where}"
        raise CategoriesError(msg) from exc
    except Exception as exc:
        # PyYAML's constructors raise plain errors for values such as a bad date,
        # a bad !!int or too deep nesting; their text can quote the value.
        msg = "not valid YAML"
        raise CategoriesError(msg) from exc
    try:
        return CategoriesConfig.model_validate(data)
    except ValidationError as exc:
        raise CategoriesError(describe_validation_error(exc)) from exc


def _keyword_matches(keyword: str, haystack: str) -> bool:
    """Case-insensitive substring (with end-wildcard) match."""
    kw = keyword.lower()
    if kw.endswith(_WILDCARD_SUFFIX):
        return kw[:-1] in haystack
    return kw in haystack


def _word_matches(keyword: str, name: str) -> bool:
    """Case-insensitive whole-word (with end-wildcard) match in a vendor name."""
    kw = keyword.lower()
    if kw.endswith(_WILDCARD_SUFFIX):
        pattern = rf"(?<![a-z0-9]){re.escape(kw[:-1])}"
    else:
        pattern = rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])"
    return re.search(pattern, name) is not None


def _hits(row: FeedRow, config: CategoriesConfig) -> list[tuple[str, str]]:
    """Return the (slug, keyword) pairs that match the row, slugs in config order."""
    refs = [ref.lower() for ref in row.refs]
    vendors = [vendor.lower() for vendor in row.vendors]

    def in_vendors(kw: str) -> bool:
        return any(_word_matches(kw, vendor) for vendor in vendors)

    def in_refs_or_vendors(kw: str) -> bool:
        return any(_keyword_matches(kw, ref) for ref in refs) or in_vendors(kw)

    hits = [
        (slug, kw)
        for slug, keywords in config.stack_keywords.items()
        for kw in keywords
        if in_refs_or_vendors(kw)
    ] + [
        (slug, kw)
        for slug, keywords in config.vendor_keywords.items()
        for kw in keywords
        if in_vendors(kw)
    ]
    order = list(config.stack_keywords) + list(config.vendor_keywords)
    return sorted(hits, key=lambda hit: order.index(hit[0]))


def matched_categories(row: FeedRow, config: CategoriesConfig) -> list[str]:
    """Return the ecosystem slugs whose keywords matched the row's refs or vendors."""
    return list(dict.fromkeys(slug for slug, _ in _hits(row, config)))


def matched_keywords(row: FeedRow, config: CategoriesConfig) -> list[str]:
    """Return the specific keywords that matched the row's refs or vendors.

    Complements :func:`matched_categories` — same match logic, but surfaces
    *which keywords* triggered the match. Wildcards return their configured
    form (e.g. ``@typescript-eslint/*``), not the expanded substring.
    """
    return list(dict.fromkeys(kw for _, kw in _hits(row, config)))
