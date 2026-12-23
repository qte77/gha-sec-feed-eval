"""Red-phase tests for `gha_sec_feed_eval.filter`.

Loads `categories/default.yaml` (or a consumer override), matches each
FeedRow's refs against the ecosystem keyword lists, and returns the
slugs of every ecosystem that matched. Phase 2b — module 3.

Match semantics per docs/categories.md:

* Case-insensitive substring match against `refs[*]`.
* Wildcard `*` is supported only at the END of a keyword token; everything
  preceding the `*` must appear as a substring of the URL.
* A row with no matches yields an empty `matched_categories` list and
  is dropped from the C2 output by downstream code.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from gha_sec_feed_eval.filter import (
    CategoriesConfig,
    CategoriesError,
    load_categories,
    matched_categories,
    matched_keywords,
)
from gha_sec_feed_eval.models import FeedRow

# -- helpers ----------------------------------------------------------------


def _row(refs: list[str], vendors: list[str] | None = None) -> FeedRow:
    return FeedRow.model_validate(
        {
            "vendors": vendors or [],
            "id": "CVE-2026-12345",
            "source": "nvd",
            "published": "2026-05-31T00:00:00Z",
            "severity": "high",
            "cvss": 8.0,
            "epss": 0.1,
            "kev": False,
            "refs": refs,
            "schema_version": "1.0.0",
        }
    )


# Minimal config used by most tests — avoids depending on the shipped
# categories/default.yaml so a default-categories rename doesn't ripple
# into 30 unrelated tests.
_MINIMAL_CONFIG = CategoriesConfig.model_validate(
    {
        "stack_keywords": {
            "python": ["pip", "fastapi", "pydantic"],
            "typescript": ["npm", "react", "@typescript-eslint/*"],
            "github-actions": ["actions/checkout"],
        },
        "match_strategy": "keyword-in-refs-or-affected-products",
    }
)


# MARK: config loading


def test_load_categories_returns_pydantic_model(tmp_path):
    yaml_path = tmp_path / "categories.yaml"
    yaml_path.write_text(
        "stack_keywords:\n"
        "  python:\n    - pip\n"
        'match_strategy: "keyword-in-refs-or-affected-products"\n'
    )
    cfg = load_categories(yaml_path)
    assert isinstance(cfg, CategoriesConfig)
    assert cfg.stack_keywords == {"python": ["pip"]}


def test_load_categories_refuses_priority_thresholds_without_its_value(tmp_path):
    """The field was deprecated in 0.2.0 and is removed (#90): a file that
    still sets it is refused, naming the key but not its value."""
    yaml_path = tmp_path / "categories.yaml"
    yaml_path.write_text(
        "stack_keywords:\n"
        "  python:\n    - pip\n"
        "priority_thresholds: {act_now: 8.5, this_week: 5.5}\n"
        'match_strategy: "keyword-in-refs-or-affected-products"\n'
    )
    with pytest.raises(CategoriesError, match="priority_thresholds") as info:
        load_categories(yaml_path)
    assert "8.5" not in str(info.value)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"a: 1\nb: c: d\n", "not valid YAML at line 2, column 5"),
        (b"- python\n- pip\n", "top level (model_type)"),
        (b"", "top level (model_type)"),
        (b"stack_keywords:\n  python: [pip]\n", "match_strategy (missing)"),
        (b"\xff\xfe not text\n", "not valid UTF-8"),
        (b"stack_keywords: {}\nwhen: 2026-13-45\n", "not valid YAML"),
        (b"stack_keywords: !!int secret-abc\n", "not valid YAML"),
        (b"stack_keywords: !!bool secret-abc\n", "not valid YAML"),
        (b"stack_keywords: " + b"[" * 5000 + b"]" * 5000 + b"\n", "not valid YAML"),
    ],
    ids=[
        "bad-yaml",
        "a-list",
        "empty",
        "missing-field",
        "not-utf8",
        "bad-date",
        "bad-int-tag",
        "bad-bool-tag",
        "too-deep",
    ],
)
def test_load_categories_refuses_an_unusable_file(tmp_path, content, message):
    """Every unusable file gives the same error type, with a message that names
    the cause and the YAML position but never a value from the file."""
    yaml_path = tmp_path / "categories.yaml"
    yaml_path.write_bytes(content)
    with pytest.raises(CategoriesError) as info:
        load_categories(yaml_path)
    assert str(info.value) == message


def test_load_categories_refuses_a_path_it_cannot_read(tmp_path):
    with pytest.raises(CategoriesError, match=r"^cannot be read \("):
        load_categories(tmp_path)


_STRATEGY = 'match_strategy: "keyword-in-refs-or-affected-products"\n'


def test_load_categories_refuses_a_repeated_top_level_key(tmp_path):
    """A second `stack_keywords` block would silently replace the first (#97)."""
    default = Path("categories/default.yaml").read_text(encoding="utf-8")
    if not default.endswith("\n"):
        default += "\n"
    line = default.count("\n") + 1
    yaml_path = tmp_path / "categories.yaml"
    yaml_path.write_text(default + "stack_keywords: {go: [golang]}\n", encoding="utf-8")
    with pytest.raises(CategoriesError) as info:
        load_categories(yaml_path)
    assert str(info.value) == f"repeated key stack_keywords at line {line}, column 1"


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (
            "stack_keywords:\n  python: [pip]\n  python: [poetry]\n",
            "repeated key python at line 3, column 3",
        ),
        (
            "stack_keywords:\n  python: [pip]\n  go: [golang]\n  python: [poetry]\n",
            "repeated key python at line 4, column 3",
        ),
        (
            "stack_keywords:\n  " + "k" * 100 + ": [a]\n  " + "k" * 100 + ": [b]\n",
            "repeated key " + "k" * 40 + " at line 3, column 3",
        ),
        (
            "stack_keywords:\n  " + "9" * 60 + ": [a]\n  " + "9" * 60 + ": [b]\n",
            "repeated key " + "9" * 40 + " at line 3, column 3",
        ),
        (
            "stack_keywords:\n  1: [a]\n  0x1: [b]\n",
            "repeated key 0x1 at line 3, column 3",
        ),
    ],
    ids=["ecosystem", "ecosystem-apart", "long-key-cut", "long-int-key-cut", "same-int-value"],
)
def test_load_categories_refuses_a_repeated_nested_key(body, message, tmp_path):
    """The key is named as written, cut to 40 characters like other keys from
    the file, with its position; never a value."""
    yaml_path = tmp_path / "categories.yaml"
    yaml_path.write_text(body + _STRATEGY, encoding="utf-8")
    with pytest.raises(CategoriesError) as info:
        load_categories(yaml_path)
    assert str(info.value) == message


def test_load_categories_does_not_put_a_mapping_key_in_the_message(tmp_path):
    yaml_path = tmp_path / "categories.yaml"
    yaml_path.write_text("? {secret: 1}\n: x\n? {secret: 1}\n: y\n", encoding="utf-8")
    with pytest.raises(CategoriesError) as info:
        load_categories(yaml_path)
    assert "secret" not in str(info.value)
    assert str(info.value).startswith("not valid YAML")


def test_load_categories_lets_an_explicit_key_override_a_merged_one(tmp_path):
    """A YAML merge key (`<<`) is not a repeat: the explicit key wins, as YAML says."""
    yaml_path = tmp_path / "categories.yaml"
    yaml_path.write_text(
        "stack_keywords:\n  <<: {python: [pip], go: [golang]}\n  python: [poetry]\n" + _STRATEGY,
        encoding="utf-8",
    )
    cfg = load_categories(yaml_path)
    assert cfg.stack_keywords == {"python": ["poetry"], "go": ["golang"]}


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (
            "stack_keywords:\n  <<: {python: [pip], python: [poetry]}\n",
            "repeated key python at line 2, column 23",
        ),
        (
            "stack_keywords:\n  <<: [{python: [pip], python: [poetry]}]\n",
            "repeated key python at line 2, column 24",
        ),
        (
            "stack_keywords:\n  <<: {python: [pip]}\n  <<: {python: [poetry]}\n",
            "repeated key << at line 3, column 3",
        ),
    ],
    ids=["merge-source", "merge-source-in-list", "two-merge-keys"],
)
def test_load_categories_refuses_a_repeated_key_in_a_merge(body, message, tmp_path):
    """A merged mapping is checked too, and a second `<<` would drop the first."""
    yaml_path = tmp_path / "categories.yaml"
    yaml_path.write_text(body + _STRATEGY, encoding="utf-8")
    with pytest.raises(CategoriesError) as info:
        load_categories(yaml_path)
    assert str(info.value) == message


def test_load_categories_accepts_a_merged_mapping_reused_through_an_alias(tmp_path):
    """Merging rewrites the anchored mapping; its reuse is not a repeat."""
    yaml_path = tmp_path / "categories.yaml"
    yaml_path.write_text(
        "stack_keywords:\n  <<: &m\n    <<: {python: [pip]}\n    python: [poetry]\n"
        "vendor_keywords: *m\n" + _STRATEGY,
        encoding="utf-8",
    )
    cfg = load_categories(yaml_path)
    assert cfg.stack_keywords == {"python": ["poetry"]}
    assert cfg.vendor_keywords == {"python": ["poetry"]}


def test_load_categories_accepts_an_equals_sign_key(tmp_path):
    """`=` resolves to YAML's value tag; it is still an ordinary key."""
    yaml_path = tmp_path / "categories.yaml"
    yaml_path.write_text("stack_keywords:\n  =: [x]\n" + _STRATEGY, encoding="utf-8")
    assert load_categories(yaml_path).stack_keywords == {"=": ["x"]}


def test_load_categories_loads_shipped_defaults():
    """The repo-shipped categories/default.yaml is a valid config."""
    cfg = load_categories("categories/default.yaml")
    assert "python" in cfg.stack_keywords
    assert "github-actions" in cfg.stack_keywords
    assert "actions/checkout" in cfg.stack_keywords["github-actions"]


def test_load_categories_raises_on_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_categories(tmp_path / "does-not-exist.yaml")


@pytest.mark.parametrize(
    "bad_strategy",
    ["", "regex", "keyword-only", "KEYWORD-IN-REFS-OR-AFFECTED-PRODUCTS"],
)
def test_categories_config_rejects_unknown_match_strategy(bad_strategy: str):
    with pytest.raises(ValidationError):
        CategoriesConfig.model_validate(
            {
                "stack_keywords": {"python": ["pip"]},
                "match_strategy": bad_strategy,
            }
        )


def test_categories_config_rejects_empty_stack_keywords():
    """An empty stack_keywords map matches nothing — likely a config error."""
    with pytest.raises(ValidationError):
        CategoriesConfig.model_validate(
            {
                "stack_keywords": {},
                "match_strategy": "keyword-in-refs-or-affected-products",
            }
        )


# MARK: matching — basics


def test_no_refs_matches_nothing():
    row = _row(refs=[])
    assert matched_categories(row, _MINIMAL_CONFIG) == []


def test_single_keyword_match_in_single_ecosystem():
    row = _row(refs=["https://pypi.org/project/pydantic/2.10/"])
    assert matched_categories(row, _MINIMAL_CONFIG) == ["python"]


def test_keyword_match_is_case_insensitive():
    row = _row(refs=["https://github.com/pydata/PYDANTIC/issues/1"])
    assert "python" in matched_categories(row, _MINIMAL_CONFIG)


def test_multiple_ecosystems_match_in_same_ref():
    """A single ref URL can hit keywords from different ecosystems —
    each matched ecosystem appears once, regardless of how many keywords
    inside it matched."""
    row = _row(refs=["https://github.com/actions/checkout/issues/pip-cache"])
    matches = set(matched_categories(row, _MINIMAL_CONFIG))
    assert matches == {"python", "github-actions"}


def test_advisory_with_no_keywords_matches_nothing():
    row = _row(
        refs=[
            "https://nvd.nist.gov/vuln/detail/CVE-2026-12345",
            "https://www.cve.org/CVERecord?id=CVE-2026-12345",
        ]
    )
    assert matched_categories(row, _MINIMAL_CONFIG) == []


def test_each_ecosystem_appears_at_most_once_per_row():
    """Multiple keywords from the same ecosystem inside one URL must
    NOT double-count the ecosystem slug."""
    row = _row(refs=["https://pypi.org/pip-fastapi-pydantic-combo"])
    matches = matched_categories(row, _MINIMAL_CONFIG)
    assert matches.count("python") == 1


# MARK: wildcard


def test_wildcard_keyword_matches_prefix():
    """`@typescript-eslint/*` matches `@typescript-eslint/parser`."""
    row = _row(
        refs=[
            "https://github.com/typescript-eslint/typescript-eslint/blob/main/packages/@typescript-eslint/parser/README.md"
        ]
    )
    assert "typescript" in matched_categories(row, _MINIMAL_CONFIG)


def test_wildcard_keyword_does_not_match_without_prefix():
    """A URL without the wildcard's prefix substring does NOT match."""
    row = _row(refs=["https://example.com/unrelated/path"])
    assert matched_categories(row, _MINIMAL_CONFIG) == []


# MARK: vendors (affected products)

# The feed's `vendors` are CPE vendors, GitHub org names or GHSA package
# names, such as "python", "nodejs", "docker", "github". `vendor_keywords`
# match only there, so a name such as "github" does not hit every github.com
# URL in `refs`.
_VENDOR_CONFIG = CategoriesConfig.model_validate(
    {
        "stack_keywords": {
            "python": ["fastapi", "uv"],
            "go": ["go"],
            "docker": ["dockerfile"],
            "github-actions": ["actions/checkout"],
        },
        "vendor_keywords": {
            "docker": ["docker"],
            "github-actions": ["github"],
            "python": ["python"],
        },
        "match_strategy": "keyword-in-refs-or-affected-products",
    }
)
_PLAIN_REFS = ["https://www.cve.org/CVERecord?id=CVE-2026-12345"]  # no keyword inside


def test_stack_keyword_matches_a_vendor_as_a_whole_word():
    row = _row(refs=_PLAIN_REFS, vendors=["FastAPI"])
    assert matched_categories(row, _VENDOR_CONFIG) == ["python"]


def test_short_keyword_does_not_match_inside_a_longer_vendor_name():
    """`uv` must not match `uvicorn`, nor `go` match `google`."""
    row = _row(refs=_PLAIN_REFS, vendors=["uvicorn", "google"])
    assert matched_categories(row, _VENDOR_CONFIG) == []


def test_vendor_name_matches_between_separators():
    row = _row(refs=_PLAIN_REFS, vendors=["Python Software Foundation", "docker-inc"])
    assert matched_categories(row, _VENDOR_CONFIG) == ["python", "docker"]


def test_vendor_keywords_do_not_match_refs():
    """`github` in vendor_keywords must not label every github.com URL."""
    row = _row(refs=["https://github.com/example/project/security/advisories/1"])
    assert matched_categories(row, _VENDOR_CONFIG) == []


def test_vendor_matches_follow_the_stack_keywords_order():
    row = _row(refs=_PLAIN_REFS, vendors=["github", "docker", "python"])
    assert matched_categories(row, _VENDOR_CONFIG) == ["python", "docker", "github-actions"]


def test_matched_keywords_include_vendor_hits():
    row = _row(refs=["https://pypi.org/project/fastapi/"], vendors=["docker"])
    assert matched_keywords(row, _VENDOR_CONFIG) == ["fastapi", "docker"]


def test_wildcard_keyword_matches_a_vendor_that_starts_with_it():
    row = _row(refs=_PLAIN_REFS, vendors=["@typescript-eslint/parser"])
    assert matched_categories(row, _MINIMAL_CONFIG) == ["typescript"]
    assert matched_keywords(row, _MINIMAL_CONFIG) == ["@typescript-eslint/*"]


def test_keyword_dots_are_literal_in_vendor_matching():
    """`node.js` must not act as a regex and match `nodexjs`."""
    config = CategoriesConfig.model_validate(
        {
            "stack_keywords": {"typescript": ["node.js"]},
            "match_strategy": "keyword-in-refs-or-affected-products",
        }
    )
    assert matched_categories(_row(refs=_PLAIN_REFS, vendors=["nodexjs"]), config) == []
    assert matched_categories(_row(refs=_PLAIN_REFS, vendors=["node.js"]), config) == ["typescript"]


def test_slug_only_in_vendor_keywords_follows_the_stack_slugs():
    config = CategoriesConfig.model_validate(
        {
            "stack_keywords": {"python": ["fastapi"]},
            "vendor_keywords": {"kubernetes": ["kubernetes"]},
            "match_strategy": "keyword-in-refs-or-affected-products",
        }
    )
    row = _row(refs=["https://pypi.org/project/fastapi/"], vendors=["kubernetes"])
    assert matched_categories(row, config) == ["python", "kubernetes"]


def test_keyword_hit_through_ref_and_vendor_is_listed_once():
    row = _row(refs=["https://pypi.org/project/fastapi/"], vendors=["fastapi"])
    assert matched_categories(row, _VENDOR_CONFIG) == ["python"]
    assert matched_keywords(row, _VENDOR_CONFIG) == ["fastapi"]


def test_vendor_keywords_are_optional():
    assert _MINIMAL_CONFIG.vendor_keywords == {}


@pytest.mark.parametrize(
    ("vendor", "slug"),
    [
        ("python", "python"),
        ("nodejs", "typescript"),
        ("docker", "docker"),
        ("github", "github-actions"),
    ],
)
def test_shipped_defaults_match_the_feed_vendor_names(vendor: str, slug: str):
    config = load_categories("categories/default.yaml")
    row = _row(refs=_PLAIN_REFS, vendors=[vendor])
    assert matched_categories(row, config) == [slug]


def test_shipped_defaults_do_not_label_github_urls_as_github_actions():
    config = load_categories("categories/default.yaml")
    row = _row(refs=["https://github.com/example/project/security/advisories/1"])
    assert matched_categories(row, config) == []


# MARK: matched_keywords — specific triggering keywords


def test_matched_keywords_returns_specific_triggering_keywords_de_duplicated():
    """matched_keywords surfaces which keywords from stack_keywords actually
    matched the row's refs — distinct from matched_categories which returns
    only ecosystem slugs. Pins de-duplication when the same keyword matches
    multiple refs."""
    row = _row(
        refs=[
            "https://pypi.org/project/pydantic/2.10/",
            "https://github.com/actions/checkout/issues/1",
            "https://example.com/another-pydantic-ref",
        ]
    )
    triggered = matched_keywords(row, _MINIMAL_CONFIG)
    # Pydantic + actions/checkout matched; pydantic appears in two refs but
    # surfaces once.
    assert set(triggered) == {"pydantic", "actions/checkout"}
    assert len(triggered) == 2


def test_matched_keywords_supports_wildcard_keywords():
    """Wildcard keywords from the config (e.g. @typescript-eslint/*) surface
    in the matched list as their configured string, not the expanded match."""
    row = _row(
        refs=["https://example.com/@typescript-eslint/parser/issues"],
    )
    assert matched_keywords(row, _MINIMAL_CONFIG) == ["@typescript-eslint/*"]


# MARK: stability / property tests


def test_matched_categories_is_idempotent():
    """Calling matched_categories twice on the same row yields the same
    set of slugs (no hidden state, no list-order drift)."""
    row = _row(
        refs=[
            "https://pypi.org/pydantic",
            "https://github.com/actions/checkout",
        ]
    )
    first = matched_categories(row, _MINIMAL_CONFIG)
    second = matched_categories(row, _MINIMAL_CONFIG)
    assert sorted(first) == sorted(second)


@settings(max_examples=50, deadline=None)
@given(refs=st.lists(st.text(min_size=0, max_size=200), max_size=10))
def test_property_match_count_never_exceeds_ecosystem_count(refs: list[str]):
    row = _row(refs=refs)
    matches = matched_categories(row, _MINIMAL_CONFIG)
    assert len(matches) <= len(_MINIMAL_CONFIG.stack_keywords)
    # No duplicates.
    assert len(matches) == len(set(matches))


@settings(max_examples=50, deadline=None)
@given(extra=st.text(min_size=0, max_size=50))
def test_property_appending_non_matching_text_does_not_remove_matches(extra: str):
    """Adding more text to a ref can only add matches, never remove them."""
    base_refs = ["https://pypi.org/pydantic"]
    row_base = _row(refs=base_refs)
    row_extended = _row(refs=[base_refs[0] + extra])
    base_matches = set(matched_categories(row_base, _MINIMAL_CONFIG))
    extended_matches = set(matched_categories(row_extended, _MINIMAL_CONFIG))
    assert base_matches.issubset(extended_matches)
