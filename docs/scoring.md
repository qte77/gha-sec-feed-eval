---
title: Priority scoring formula
purpose: Locked 0–10 priority score and act_now/this_week/monitor bucketing, with cve-sentry attribution.
created: 2026-06-01
updated: 2026-12-31
category: technical
---

## Locked formula

Locked at v1.0.0. Modifying this is a stop-and-ask trigger; bump C2
schema if the change is non-trivial.

```python
def priority_score(row: FeedRow) -> float:
    score = 0.0
    if row.kev:
        score += 2.0
    if has_active_exploit(row):
        score += 2.0
    if row.epss is not None:
        score += row.epss * 2.0
    days_old = (now() - row.published).days
    score += min(2.0, max(0.0, 2.0 - (days_old / 7.0) * 2.0))
    if row.cvss is not None and row.cvss >= 9.0:
        score += 2.0
    return round(min(score, 10.0), 2)


def priority_category(score: float) -> str:
    if score >= 8.0:
        return "act_now"
    if score >= 5.0:
        return "this_week"
    return "monitor"
```

## Factor table

| Factor | Points | Rationale |
|---|---|---|
| CISA KEV | +2.0 | Listed in Known Exploited Vulnerabilities |
| Active exploit | +2.0 | KEV listing, or public PoC / Metasploit / Exploit-DB indicators in `refs` |
| EPSS | up to +2.0 | `epss_score × 2.0` — probabilistic exploit forecast |
| Recency | up to +2.0 | `min(2.0, max(0, 2.0 − (days_old / 7) × 2.0))` |
| CVSS ≥ 9.0 | +2.0 | Critical-severity bump |

A row dated in the future gets the same recency points as a row published
today. Before C2 2.1.0 it got more than 2.0, so a future-dated row could
reach Act-Now on recency alone.

Rows with `source` `ghsa-malware` get no score and no bucket: they are listed apart (see [Malware advisories](contracts.md#malware-advisories)).

Categories from total:

- **Act-Now** (≥ 8.0)
- **This-Week** (5.0 – 7.9)
- **Monitor** (< 5.0)

## Active-exploit heuristic

`has_active_exploit(row)` returns True if any of:

- `row.kev` is true, whatever the `source`: a KEV listing means observed
  exploitation, and the producer keeps the flag when it merges a KEV entry
  into a row of another source
- `row.source == "cisa-kev"`
- Any `ref` URL host matches `exploit-db.com`, `packetstormsecurity.com`,
  or `metasploit-framework`
- Any `ref` URL path contains `/poc/` or ends in `/exploit`

So a KEV-listed row gets +4.0 in total: +2.0 for the listing and +2.0 for
active exploitation. Before C2 1.2.0 the second part needed the source
`cisa-kev` or a matching `ref`.

The heuristic is intentionally conservative — false negatives bias the
score downward into `this_week`, which is the correct safe default.

## Mandatory sanity test

`CVSS 10.0 + KEV true + EPSS null + recency = 0 days` must score
`≥ 8.0` (Act-Now) for every `source`. If the formula ever fails this
floor, stop and ask the user. Encoded as a unit test.

The floor holds on the publication day only. The recency bonus then
falls by 2/7 a day, so the same row scores 7.71 a day later and moves to
`this_week`; from day 7 only an EPSS of about 0.998 or higher keeps it
in `act_now` (the score is rounded to two decimals).
Recency counts from the row's `published` date, and the producer
(`gha-sec-feed`) sets it per source. NVD and GHSA return only CVEs
published inside the producer's `--since` window (default 7 days); when
one of them returns the CVE in the same run, the producer keeps that row
and its publication date and only sets the `kev` flag. For an MSRC row
the date is the release date of the monthly MSRC document. A CVE that
only KEV returns carries KEV's `dateAdded` but no CVSS score, which is
the case for an older CVE newly added to KEV.

### Decision: KEV criticals may age out of `act_now` (2026-12-31)

Keep the decay; don't floor KEV rows with CVSS 9.0 or higher at 8.0.
The formula stays locked at v1.0.0 and the contract version is unchanged.
Recency keeps counting from `published`; counting from the KEV listing
date would be a formula change. A test pins day 1 with no EPSS value at
7.71 (`this_week`). See
[#111](https://github.com/qte77/gha-sec-feed-eval/issues/111).

## Citation

The formula shape is adapted from
[`jcastanedacano/cve-sentry`](https://github.com/jcastanedacano/cve-sentry)'s
Sentry Priority Score — a security-practitioner-developed formula
validated empirically against multiple sources and triage decisions.
This project borrows the formula shape without forking the code:
cve-sentry is AGPL-3.0 and Azure/M365-focused; our scope and licensing
diverge. See
[the cve-sentry README](https://github.com/jcastanedacano/cve-sentry#readme)
for the original treatment.
