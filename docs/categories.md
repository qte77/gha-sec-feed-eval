---
title: Default categories and override guide
purpose: Explains the default ecosystem keywords shipped in categories/default.yaml and how consumers override them.
created: 2026-06-01
updated: 2026-12-23
category: technical
---

## Why defaults

Defaults are deliberately broad — Python, TypeScript, Rust, Go, Docker,
GitHub Actions — so that any user evaluating this tool out-of-the-box sees
useful output on first run. Consumer-specific narrowing happens via
override.

The shipped defaults live in
[`categories/default.yaml`](../categories/default.yaml).

## File shape

```yaml
stack_keywords:
  python:
    - pip
    - poetry
    # ...
  typescript:
    - "@typescript-eslint/*"   # wildcard supported
    # ...
vendor_keywords:               # optional
  github-actions:
    - github
  # ...
match_strategy: "keyword-in-refs-or-affected-products"
```

- `stack_keywords` — ecosystem slug → keyword list. Keywords match
  case-insensitively as a substring of a `refs` URL, or as a whole word in
  a `vendors` name (so `uv` matches the vendor `uv` but not `uvicorn`).
  Any character other than a letter or digit ends a word, so `echo` also
  matches the vendor `laravel-echo`.
  Wildcard `*` supported at end of token.
- `vendor_keywords` — optional, same shape. Matched as whole words against
  `vendors` only, never against `refs`. Use it for names that appear in
  almost every URL: `github` would put every github.com link into a
  category. The feed's `vendors` are CPE vendor names, GitHub
  organisation names taken from refs, or GHSA package names. The defaults
  list `python`, `nodejs`, `docker` and `github`, names that occur often
  there. The `github` vendor labels a row `github-actions`, but it covers
  GitHub products in general, such as GitHub Enterprise Server, the GitHub
  MCP Server and the CodeQL CLI, and now and then a project outside GitHub
  whose vendor the feed took from a github.com link. This is kept on
  purpose. Removing `github` from `vendor_keywords` drops this vendor
  match only: a row that also matches another keyword, a `github-actions`
  stack keyword included, stays in the output under that category.
- `match_strategy` — currently only `keyword-in-refs-or-affected-products`
  is supported. "Affected products" are the feed's `vendors`.

Any other key is refused. That includes `priority_thresholds`, which
v0.2.0 still accepted with a warning and ignored: the buckets always use
the fixed cutoffs in [`docs/scoring.md`](scoring.md). v0.1.0 requires it.

A file that cannot be read, is not UTF-8 text, is not valid YAML, repeats a
key in the same mapping or is not a valid config stops the run before any
output, with one line `error: categories file is not usable: …` and exit code
2. The line names the cause: for a syntax error the YAML position, for a
repeated key the key and its position, for an invalid config the failing keys
and error types. Keys are cut to 40 characters. It never shows a value from
the file, unless an alias reuses that value as a repeated key; for an alias
the position is that of its anchor. Mappings brought in by a YAML merge key
(`<<`) are checked too, and a key that overrides a merged one is not a
repeat; two `<<` keys in one mapping are, so list the sources in one
(`<<: [*a, *b]`).

## How filtering works

For each C1 row:

1. Lowercase all `refs[*]` URLs and `vendors[*]` names.
2. For each `(slug, keywords)` pair in `stack_keywords`, if ANY keyword is
   a substring of a ref or a whole word in a vendor name, add `slug` to the
   row's `matched_categories`. Do the same for `vendor_keywords`, checking
   vendor names only.
3. If `matched_categories` is empty, the row is dropped from C2 output.
4. If non-empty, the row proceeds to scoring + enrichment.

## How to override (consumers)

Consumers point `--categories-file` (CLI) or `categories_file` (reusable
workflow input) at their own YAML file matching the same shape. Common
patterns:

- **Narrow** to one ecosystem (e.g., Python-only at a Python shop).
- **Replace** keyword lists with internal package names.

Example consumer override:

```yaml
stack_keywords:
  internal-services:
    - acme-billing
    - acme-payments
  python:
    - fastapi
    - sqlalchemy
match_strategy: "keyword-in-refs-or-affected-products"
```

Run with override:

```bash
python -m gha_sec_feed_eval \
  --feed-url https://raw.githubusercontent.com/qte77/gha-sec-feed/main/data/feed.jsonl \
  --categories-file /path/to/consumer-categories.yaml \
  --output-dir ./data
```

The reusable workflow can't take a file from your repo: its job holds
only the evaluator's checkout. See
[Categories override](consumer-guide.md#categories-override) for the
options, and [`docs/consumer-guide.md`](consumer-guide.md) for the full
integration recipe.
