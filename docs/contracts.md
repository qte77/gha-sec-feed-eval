---
title: Contracts (C1 input + C2 output)
purpose: Authoritative schemas for the C1 feed we consume and the C2 output we emit. Lists the accepted C1 versions and the emitted C2 version.
created: 2026-06-01
updated: 2026-12-23
category: technical
---

## C1 — Input (consumed from `qte77/gha-sec-feed`)

**Source:** [raw.githubusercontent.com/qte77/gha-sec-feed/main/data/feed.jsonl](https://raw.githubusercontent.com/qte77/gha-sec-feed/main/data/feed.jsonl)
**Format:** JSONL (one JSON object per line).
**Accepted versions:** `schema_version` in `{"1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"}` (see `SUPPORTED_C1_SCHEMA_VERSIONS` in [`src/gha_sec_feed_eval/models.py`](../src/gha_sec_feed_eval/models.py)). All bumps are **additive**: 1.1.0 added `cwes` + `description`; 1.2.0 adds `vendors` + `keywords_matched`, all with safe defaults so older rows remain valid; 1.3.0 and 1.4.0 add no field, only the `source` values `ghsa` and `msrc` (per producer's [`docs/SCHEMA.md` §"Version history"](https://github.com/qte77/gha-sec-feed/blob/main/docs/SCHEMA.md)). The eval accepts 1.5.0 ahead of the feed: it is to add only the `source` value `ghsa-malware`, and the feed does not emit it yet (see [qte77/gha-sec-feed#117](https://github.com/qte77/gha-sec-feed/issues/117)). Any version outside this set is a stop-and-ask trigger — the loader rejects loudly.

```json
{
  "id": "CVE-2026-12345",
  "source": "nvd",
  "published": "2026-05-31T00:00:00Z",
  "severity": "critical",
  "cvss": 9.8,
  "epss": 0.87,
  "kev": true,
  "refs": ["https://..."],
  "cwes": ["CWE-89"],
  "description": "SQL injection in /api/v1/users",
  "schema_version": "1.1.0"
}
```

### Fields

| Field | Type | Since | Notes |
|---|---|---|---|
| `id` | string | 1.0.0 | CVE / IOC identifier; a `ghsa` row without a CVE carries its GHSA id. At most 200 characters; the evaluator rejects a longer one. |
| `source` | enum | 1.0.0 | `nvd`, `cisa-kev`, `epss`, `ghsa`, `osv`, `redhat`, `ubuntu`, `urlhaus`, `threatfox`, `malwarebazaar`, `msrc`, `ghsa-malware`. The feed has `ghsa` rows since 1.3.0 and `msrc` rows since 1.4.0. `ghsa-malware` (1.5.0) marks GitHub's malware advisories: such rows are listed apart, see [Malware advisories](#malware-advisories). |
| `published` | string | 1.0.0 | ISO-8601 with `Z` suffix |
| `severity` | enum | 1.0.0 | `critical`, `high`, `medium`, `low`, `unknown` (lowercase) |
| `cvss` | float \| null | 1.0.0 | CVSS v3 base score. Missing → treat as 0 for scoring. |
| `epss` | float \| null | 1.0.0 | EPSS probability [0, 1]. Missing → fall back to live fetch (off by default in tests). `ghsa` rows can carry a value: the producer's [`fetchers/ghsa.py`](https://github.com/qte77/gha-sec-feed/blob/main/src/gha_sec_feed/fetchers/ghsa.py) copies it from the advisory. |
| `kev` | bool | 1.0.0 | Listed in CISA Known Exploited Vulnerabilities |
| `refs` | string[] | 1.0.0 | Reference URLs (advisory, PoC, vendor) |
| `cwes` | string[] | **1.1.0** | CWE-prefixed weakness identifiers. Default `[]`. |
| `description` | string | **1.1.0** | English free text. Default `""`. |
| `vendors` | string[] | **1.2.0** | CPE-derived vendor identifiers (lowercased). Default `[]`. |
| `keywords_matched` | string[] | **1.2.0** | Subset of producer's `settings.keywords` that matched `id + description`. Per-producer-run semantic. Default `[]`. **Distinct from C2's `matched_keywords`**, which reflects eval's category keywords vs `refs` and `vendors`. |
| `schema_version` | string | 1.0.0 | One of `SUPPORTED_C1_SCHEMA_VERSIONS`. |

> **Naming distinction:** C1 `keywords_matched` (producer-side, `settings.keywords` vs `id + description`) ≠ C2 `matched_keywords` (eval-side, category keywords vs `refs` and `vendors`). The collision was deliberately avoided by keeping the two names distinct.

## C2 — Output (emitted to `data/priority.jsonl`)

**Format:** JSONL. One C2 object per row that passed the category filter. `ghsa-malware` rows are never in this file, see [Malware advisories](#malware-advisories).
**Schema:** C2 inherits every C1 field (so per-row `schema_version` is **forwarded** from the input row) and adds the enrichment fields below. The C2 envelope schema — i.e. the priority-meta.json shape, which carries the eval-side version declaration — is at `2.2.0`. 1.1.0 added `accepted_c1_schema_versions` and `matched_keywords`; 1.2.0 changes no field, but KEV-listed rows from sources other than `cisa-kev` score up to 2.0 higher (see [`docs/scoring.md`](scoring.md)); 2.0.0 removes `input_schema_version` from priority-meta.json, which was always `1.0.0` whatever was read; 2.1.0 changes no field, but a row dated in the future gets at most 2.0 for recency, as a row published today (see [`docs/scoring.md`](scoring.md)); 2.2.0 adds the `malware` list to priority-meta.json and a Malware advisories section to REPORT.md, see [Malware advisories](#malware-advisories). The version of each row is its own `schema_version`. The eval's compat range is published per-run in `priority-meta.json.accepted_c1_schema_versions`.

```json
{
  "id": "CVE-2026-12345",
  "source": "nvd",
  "published": "2026-05-31T00:00:00Z",
  "severity": "critical",
  "cvss": 9.8,
  "epss": 0.87,
  "kev": true,
  "refs": ["..."],
  "cwes": ["CWE-89"],
  "description": "SQL injection in /api/v1/users",
  "priority_score": 9.0,
  "priority_category": "act_now",
  "attack_techniques": ["T1190", "T1078.004"],
  "d3fend_countermeasures": ["D3-NTA", "D3-MFA"],
  "matched_categories": ["python", "github-actions"],
  "matched_keywords": ["django", "actions/checkout"],
  "schema_version": "1.1.0"
}
```

### Fields added beyond C1

| Field | Type | Notes |
|---|---|---|
| `priority_score` | float | Range 0.0–10.0, rounded to 2 decimals |
| `priority_category` | enum | `act_now` (≥ 8.0), `this_week` (5.0–7.9), `monitor` (< 5.0) |
| `attack_techniques` | string[] | MITRE ATT&CK IDs (e.g., `T1190`). Empty if no mapping. |
| `d3fend_countermeasures` | string[] | MITRE D3FEND IDs. Empty if no mapping. |
| `matched_categories` | string[] | Ecosystem slugs from `categories/default.yaml` that matched |
| `matched_keywords` | string[] | The specific `stack_keywords` or `vendor_keywords` that matched the row's `refs` or `vendors` (audit trail for `matched_categories`). Default `[]`. **Added in C2 1.1.0.** |

## Sibling — `data/priority-meta.json`

Single JSON object (not JSONL) with run metadata. `accepted_c1_schema_versions` is the **load-bearing self-declaration** of the eval's C1 compat range — consumers read this field to learn which feeds are safe to plug in.

```json
{
  "schema_version": "2.2.0",
  "accepted_c1_schema_versions": ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"],
  "input_source": "https://raw.githubusercontent.com/qte77/gha-sec-feed/main/data/feed.jsonl",
  "last_run": "2026-05-31T12:00:00Z",
  "total": 234,
  "by_category": {"act_now": 5, "this_week": 28, "monitor": 201},
  "by_source": {"nvd": 100, "cisa-kev": 5, "ghsa": 50, "osv": 79},
  "categories_used": "categories/default.yaml",
  "malware": []
}
```

`total`, `by_category` and `by_source` count the rows in `priority.jsonl` only. `malware` holds the `ghsa-malware` rows, see [Malware advisories](#malware-advisories).

## Sibling — `data/REPORT.md`

Human-readable Markdown rendered by `writer.py`. Sections: Act-Now,
This-Week, Monitor (each capped at 50 rows; link to raw `priority.jsonl`),
Malware advisories (newest 50; link to `priority-meta.json`),
Top ATT&CK techniques, By source, Methodology. Frontmatter satisfies
markdownlint MD041.

The feed sets no format for `id`. An id with characters other than letters,
digits and hyphens is shown as code, and characters that could break the table
appear as `\u{<hex>}`. Read ids from `priority.jsonl`, which keeps them unchanged.

## Malware advisories

Since C2 2.2.0 the eval lists rows with `source` `ghsa-malware` (C1 1.5.0) apart from the scored rows. The feed does not emit this source yet, see [qte77/gha-sec-feed#117](https://github.com/qte77/gha-sec-feed/issues/117). Such a row is:

- copied as parsed into the `malware` list of `priority-meta.json` (an optional field the row leaves out appears with its default);
- not filtered by `categories/*.yaml`, not scored, and given no EPSS lookup;
- never in `priority.jsonl`, and not counted in `total`, `by_category` or `by_source`;
- shown in the REPORT.md section Malware advisories, newest first, at most 50 rows, with the first 5 non-blank `vendors` entries as code followed by "and N more" for the rest, and the publication date. Each entry loses surrounding whitespace, is cut to 64 characters (counted before escaping, marked `…`) and is made visible as for ids above. The `malware` list keeps every entry whole. The cap on `vendors` came after v0.2.0; REPORT.md is not versioned.

The advisory link is built from the id, and only for an id in GitHub's GHSA format (`https://github.com/advisories/<id>`). Links in `refs` are not shown; any other id is plain text, as in the buckets.
