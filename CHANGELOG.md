# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Types of changes:

- `Added` for new features.
- `Changed` for changes in existing functionality.
- `Deprecated` for soon-to-be removed features.
- `Removed` for now removed features.
- `Fixed` for any bugfixes.
- `Security` in case of vulnerabilities.

<!-- scriv-insert-here -->

## [0.2.0] - 2026-12-23

### Added

- Rows with `source` `ghsa-malware` (C1 1.5.0) are listed apart: as parsed in a new `malware` list
  in `priority-meta.json` and in a Malware advisories section of `REPORT.md` (newest 50, link built
  only from a GHSA id). They are not filtered by category, not scored, get no EPSS lookup and are
  not in `priority.jsonl` or its counts. The feed does not emit this source yet
  (qte77/gha-sec-feed#117).

### Changed

- uv refuses packages younger than 3 days (`exclude-newer = "3 days"`) instead of everything released after
  2026-10-23. The fixed date made Dependabot's build-requirement update fail. Needs uv 0.9.17 or later.

- Categories now also match the feed's `vendors` (affected products), as whole
  words, so `uv` does not match `uvicorn`. Refs keep the substring match.
- New optional `vendor_keywords` list in the categories file, matched against
  `vendors` only. The defaults list `python`, `nodejs`, `docker` and `github`
  there. On the feed history (139 rows of schema 1.4.0) the defaults now keep
  134 rows instead of 40, including two KEV rows for docker.

- C2 schema 2.2.0 (additive): `priority-meta.json` gains `malware`, and C1 1.5.0 is accepted.

### Deprecated

- `priority_thresholds` in the categories file is optional now and still
  ignored. A file that sets it prints a warning, also as a workflow
  annotation; a later release will reject it. The shipped
  `categories/default.yaml` no longer has it. v0.1.0 still requires the
  field.

### Fixed

- A feed row with an unpaired surrogate escape (such as `\ud800`) in any field now stops the run
  with one `error:` line and exit code 2. Before, it passed the loader and the run ended later with a
  traceback, exit code 1 and no output.

- `make setup` finds uv right after installing it, also when `~/.local/bin` is not yet on `PATH`.
- `setup_uv` and `setup_lychee` remove their temporary files after a failure or an interrupt.

- `tag-release.yaml` looks up the exact tag name (`git/ref/tags/`), so a
  longer tag such as `v0.1.10` or `v1.0.0-rc1` no longer stops the release of
  `v0.1.1` or `v1.0.0`. Any lookup error other than "not found" now stops the
  run.

- A row dated in the future gets at most 2.0 points for recency, the same as a
  row published today. Before, the recency term grew without limit for future
  dates, so a row dated 30 days ahead with CVSS 5, no KEV and EPSS 0 scored
  10.0 (act_now) instead of 2.0 (monitor). Scores change with no field change,
  so the C2 schema version is now 2.1.0.
- An EPSS answer whose score is not a number from 0 to 1 (nan, infinite, out
  of range, a JSON boolean) or is too large for a float stops the run with one
  error line naming the row and exit code 2, writing no output. Before, nan,
  infinite, out-of-range and too-large values ended the run in a traceback
  with exit code 1, and a boolean was read as an EPSS of 1.0 or 0.0.

### Security

- `tag-release` and `publish-release` refuse network hosts that are not on their list
  (`egress-policy: block`). The lists come from the agent logs of the v0.1.0 runs.
  `bump-my-version` stays on `audit` until it has run once.

- The evaluator shows and stores the feed address without its query string or user part: in its
  error messages, in `priority-meta.json` (`input_source`) and in `REPORT.md`. A token passed in the
  query no longer reaches the uploaded artifact. The runner still prints the workflow input in the log.
- A refused address with a user part no longer prints what urlparse took for the host, which could
  be part of a password.

- `publish-release` accepts only a tag of the form `vMAJOR.MINOR.PATCH` whose commit is on `main`.
  It checks for an existing release before the attestations, and `gh release create --verify-tag`
  fails instead of creating a missing tag.

- `make setup_uv` and `make setup_lychee` download pinned releases (uv 0.14.0, lychee 0.24.2) and
  check each download's sha256 before using it.

- A feed row whose `id` is longer than 200 characters is rejected; the run stops
  with an error and exit code 2.
- EPSS lookups have a total time budget of 5 minutes. After it no new lookup
  starts and the run stops with an error and exit code 2.
- A feed row that fails validation now names the failing fields and error
  types in the error line, without their values.

## [0.1.0] - 2026-12-18

First release: a reusable workflow and a CLI that rank a security-advisory feed against your stack.

### Added

#### Evaluator

- Reads the C1 JSONL feed of [`qte77/gha-sec-feed`](https://github.com/qte77/gha-sec-feed), keeps the rows
  that match your ecosystems, scores each from 0 to 10 and writes `priority.jsonl` (C2),
  `priority-meta.json` and `REPORT.md`.
- **Input** (`loader.py`, `models.py`): accepts feed schema 1.0.0 to 1.4.0, with `ghsa` and `msrc` among the
  sources. Any other version stops the run. Errors name the line, blank lines are skipped, values are
  not converted silently, and a `published` time without a time zone is rejected.
- **Output format**: the format version (`schema_version` in `priority-meta.json`) is 2.0.0. Each row in
  `priority.jsonl` carries the `schema_version` of its feed row, and `accepted_c1_schema_versions` lists
  the feed versions that are accepted.
- **Categories** (`filter.py`, `categories/default.yaml`): a keyword matches as a substring of a row's
  `refs`, ignoring case, with `*` allowed at the end. `priority_thresholds` in the file has no effect at
  present.
- **Scoring** (`scoring.py`): KEV listing +2, active exploitation +2, EPSS x 2, recency up to +2, CVSS 9 or
  higher +2, rounded to 2 decimals. `act_now` starts at 8.0, `this_week` at 5.0. Active exploitation means
  `kev: true`, the source `cisa-kev`, or a `ref` that names exploit-db.com, packetstormsecurity.com or
  metasploit-framework, has `/poc/` in its path or ends in `/exploit`.
- **MITRE data** (`enrich/attack.py`, `enrich/d3fend.py`): ATT&CK techniques per CVE and D3FEND
  countermeasures per technique, from two small subsets in `vendor/`, not the full bundles. A test checks
  that every technique used has a countermeasure.
- **EPSS** (`enrich/epss.py`): the value in the feed row comes first. Without one, the score is fetched from
  `api.first.org`, or left empty when `GSFE_OFFLINE` is set. One failed lookup stops the run.
- **CLI** (`python -m gha_sec_feed_eval`): settings come from `GSFE_` environment variables or options.
  `--input-file` reads a local feed instead of `--feed-url`. A failed download, a response over 20 MB, a feed
  that cannot be read or a missing input file ends with one `error:` line and exit code 2.

#### Workflows

- `eval.yaml`: the reusable workflow. `eval_ref` is required and must equal the ref in `uses:`. Outputs are
  `relevant_count` and `priority_artifact`. `categories_file` is looked up in the evaluator's checkout, not
  in the caller's repo. The job stops after 10 minutes.
- `eval-dispatch.yaml`: runs `eval.yaml` by hand in this repo.
- Checks: `validate.yaml` (ruff, pyright, complexipy, markdownlint, pytest with at least 70% coverage),
  CodeQL, Trivy, OSV-Scanner, gitleaks, actionlint and a link check.
- Release in three steps: `bump-my-version.yaml`, `tag-release.yaml` and `publish-release.yaml`. Each GitHub
  release carries a source tarball and a Syft SBOM, both with a build provenance attestation. Notes, tarball
  and SBOM all come from the tag.
- Dependabot opens one grouped pull request per ecosystem.

#### Documentation and development

- [Consumer guide](docs/consumer-guide.md), architecture, contracts, scoring, categories, a runbook for the
  vendored data, and a glossary with a link to the primary source for each abbreviation.
- `make setup` installs uv if it is missing and runs `uv sync`. Run it by hand after cloning. `make smoke` runs
  the evaluator offline on a feed of five rows.
- `AGENTS.md` is the only agent instruction file. `.claude/settings.json` enables five plugins and sets
  `BASH_MAX_OUTPUT_LENGTH` and `CLAUDE_AUTOCOMPACT_PCT_OVERRIDE`.

### Changed

For callers that pinned an earlier commit on `main`:

- Breaking: `priority-meta.json` no longer has the field `input_schema_version`. It said 1.0.0 whatever was
  read.
- Every row with `kev: true` counts as actively exploited, not only rows with source `cisa-kev`. KEV-listed
  rows from other sources score up to 2.0 higher, so their `priority_category` can change, for example to
  `act_now`. These two changes are why the output format version is 2.0.0.
- A `feed_url` that redirects to a host outside the list, or to a URL without https, fails. So does a URL with
  a user name or a port other than 443. Earlier commits followed such a redirect.
- A failed download ends with exit code 2 instead of a traceback and exit code 1.
- A response over 20 MB stops the run, and the eval job stops after 10 minutes. Earlier commits had neither
  limit.
- `REPORT.md` shows an id with characters other than letters, digits and hyphens as code. `priority.jsonl`
  keeps every id unchanged.
- A line separator character (U+2028, U+2029 or U+0085) inside a description no longer stops the run with an
  "invalid JSON" error.

### Security

- The evaluator contacts five hosts only, over https: `raw.githubusercontent.com`, `api.github.com`,
  `attack.mitre.org`, `d3fend.mitre.org` and `api.first.org`. Every redirect must pass the same check before it
  is followed. `GSFE_OFFLINE` turns all requests off.
- An id from the feed cannot add headings, links, HTML or mentions to `REPORT.md`, parameters to the EPSS
  request, or workflow commands to the job log.
- All third-party actions and workflows are pinned to a full commit SHA with the exact version in a comment.
  Workflows start from `permissions: {}`, and each job gets only what it needs. The eval job does not keep the
  GitHub token in its checkout.
- harden-runner blocks connections to unlisted hosts in `actionlint`, `codeql`, `gitleaks`, `trivy` and
  `validate`. In `eval`, `links-fail-fast`, `bump-my-version`, `tag-release` and `publish-release` it only logs
  them; each file says why.
- Dependencies are locked in `uv.lock`, limited to releases before 2026-10-23. The lock includes the fixed
  versions for the advisories found during development, in anyio, certifi, pydantic-settings, urllib3 and
  wcmatch. The eval job installs exactly what the lock file lists and fails if the file is out of date. The
  versions of uv and of the build backend are fixed too.
- The tag `v0.1.0` points to a commit signed by GitHub. The tag object itself is not signed.
