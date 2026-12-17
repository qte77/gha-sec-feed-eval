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

## [0.1.0] - 2026-12-17

### Added

- **Phase 2b: core eval library + reusable workflow (#3).** All 10
  modules under `src/gha_sec_feed_eval/` shipped via strict TDD
  (Red → Green per module, 20 commits + tests). Coverage gate flipped
  from `--cov-fail-under=0` to `--cov-fail-under=70`; actual coverage
  on `src/` is 100% (446/446 stmts) over 142 non-trivial tests.

- **`models.py`** — strict pydantic v2 contracts for C1 (`FeedRow`),
  C2 (`PriorityRow`), and `priority-meta.json` (`Meta`). Per-field strict typing
  (`StrictStr`/`StrictFloat`/`StrictBool`) blocks silent coercion;
  `AwareDatetime` rejects naive `published` timestamps.
- **`scoring.py`** — locked 0-10 priority formula (KEV +2 /
  active-exploit +2 / EPSS×2 / recency / CVSS≥9 +2), clamped to 10
  and rounded to 2 decimals. `has_active_exploit(row)` heuristic
  matches `source=cisa-kev`, exploit-db / metasploit-framework /
  packetstormsecurity ref hosts, and `/poc/` / `/exploit` path
  signals. `priority_category()` thresholds at 8.0 / 5.0.
- **`filter.py`** — loads `categories/default.yaml` into a strict
  `CategoriesConfig`; `matched_categories(row, config)` returns the
  ecosystem slugs whose keywords appear in the row's refs
  (case-insensitive substring, end-`*` wildcard support).
- **`loader.py`** — `parse_feed(text)` parses JSONL with line-number
  context in errors; `SchemaVersionError(LoaderError)` raised on
  schema drift (brief-mandated stop-and-ask). Blank/whitespace lines
  skipped.
- **`http_client.py`** — single egress chokepoint with brief-mandated
  5-host allowlist ([raw.githubusercontent.com](https://raw.githubusercontent.com/),
  [api.github.com](https://api.github.com/), [attack.mitre.org](https://attack.mitre.org/),
  [d3fend.mitre.org](https://d3fend.mitre.org/), [api.first.org](https://api.first.org/)),
  https-only scheme guard, and `GSFE_OFFLINE` short-circuit. RFC-3986
  case-insensitive host comparison.
- **`enrich/attack.py`** + `vendor/attack-stix.json` — CVE → ATT&CK
  technique-ID lookup against a vendored *subset* (10 high-profile
  CVEs seeded; Log4Shell / xz / runc / spring4shell / etc.) per the
  Phase 2b decisions memo. NOT the full STIX bundle.
- **`enrich/d3fend.py`** + `vendor/d3fend-mappings.json` — ATT&CK
  technique → D3FEND countermeasure-ID lookup against a vendored
  subset; coverage-pinned to every technique referenced by
  `vendor/attack-stix.json`.
- **`enrich/epss.py`** — `resolve_epss(row, http_get=...)` follows the
  C1.epss → offline → fetch precedence. Live `api.first.org` fetch
  test gated behind [`@pytest.mark.network`](https://docs.pytest.org/en/stable/how-to/mark.html)
  per the Phase 2b decisions.
- **`writer.py`** — `write_outputs(rows, output_dir, ...)` emits
  `priority.jsonl` + `priority-meta.json` + `REPORT.md`. REPORT.md
  carries frontmatter for MD041 + three bucket sections; polish lands
  in Phase 2c (#4).
- **`config.py`** — `AppSettings` (pydantic-settings) with `GSFE_`
  env prefix + frozen.
- **`cli.py`** — `run(settings, http_get, input_file=None)`
  orchestrates the pipeline; `main(argv)` is the argparse entry.
  `--feed-url` / `--input-file` are mutually exclusive; the latter
  enables local-fixture runs (`make smoke`) without a live producer.

- **`.github/workflows/eval.yaml`** — reusable
  (`on: workflow_call`) consumer-facing workflow with the load-bearing
  `eval_ref: required: true` self-checkout pattern per
  [`qte77/gha-rxiv-paper-eval`](https://github.com/qte77/gha-rxiv-paper-eval)
  v0.2.1. Outputs `relevant_count` + `priority_artifact`.
- **`.github/workflows/eval-dispatch.yaml`** — manual-trigger wrapper
  with `concurrency:` block.

- **`tests/fixtures/feed-min.jsonl`** — 5-row realistic C1 fixture
  covering Log4Shell, xz, runc, spring4shell, and a synthetic future
  CVE. Drives both unit tests and `make smoke`.

- Repository scaffold:
  `pyproject.toml` (hatchling + bumpversion + scriv + ruff with TRY + pyright +
  complexipy ≤10 + `[tool.uv].exclude-newer`), `Makefile` (KISS qte77
  conventions adapted from `scrape-stock-kpi`), AGENTS / CONTRIBUTING /
  AGENT_LEARNINGS / AGENT_REQUESTS governance docs, `.markdownlint.json`,
  `.lychee.toml`, `.gitmessage`, devcontainer for Python 3.12, Claude Code
  settings enabling `python-dev` + `gha-dev` + `tdd-core` + `commit-helper` +
  `security-audit` from `qte77-claude-code-utils`, scriv-managed
  CHANGELOG with an insert marker, default categories
  config at `categories/default.yaml`, architecture / contracts / scoring
  / categories docs, stub package skeleton at `src/gha_sec_feed_eval/`
  (real `cli.py` + `models.py` + `scoring.py` etc. land in phase 2b).

- CI baseline: `validate.yaml` (ruff + pyright + complexipy + markdownlint +
  pytest+cov), `codeql.yaml` (Python with inline-comment dismissal),
  `links-fail-fast.yaml` (lycheeverse/lychee-action), `sbom.yaml`
  (qte77/gha-sbom-action), `actionlint.yaml`, `trivy.yaml`,
  `osv-scanner.yaml`, `gitleaks.yaml`, and a 3-workflow release split
  `bump-my-version.yaml` → `tag-release.yaml` → `publish-release.yaml`
  (annotated tags via GitHub API,
  Syft SBOM + `actions/attest-build-provenance` on the source tarball at
  publish). Every workflow uses workflow-scope `permissions: {}` with
  narrowest per-job grants and `step-security/harden-runner` as first
  step (egress-policy `audit`; tightens to `block` in 2d).

- **Consumer guide** ([docs/consumer-guide.md](docs/consumer-guide.md))
  replaces the stub: minimal caller, `eval_ref` pin rule, outputs,
  downstream artifact use, and the current `categories_file` limitation
  (paths resolve in the evaluator checkout, not the caller's repo).

- `make setup`: the standard entry point that the polyforge host runs for the repos in its
  workspace; here it runs `setup_dev` (uv if missing, then `uv sync`). This repo is not in the
  host's `config/repos.conf`, so run `make setup` by hand after cloning.

- The evaluator accepts feed schema 1.3.0 and 1.4.0 and the source `msrc`. Until now a feed in one of
  these versions stopped the run with a schema version error.

### Changed

- **`docs/GLOSSARY.md` — trimmed Tooling / infrastructure section.**
  Removed common-knowledge or already-linked entries (`GHA` / `SCA` /
  `SAST` / `CodeQL` / `TDD` / `AHA` / `KISS` / `DRY` / `YAGNI` / `MVP` /
  `PR` / `CI` / `CD`). Glossary now focuses on project-specific,
  vulnerability-data, MITRE, and format abbreviations only.
- **`docs/GLOSSARY.md` — added first-party (1P) URLs to every remaining
  abbreviation** so claims are backed by canonical sources:
  [cve.org](https://www.cve.org/), [first.org/cvss](https://www.first.org/cvss/),
  [GitHub Advisory Database](https://docs.github.com/en/code-security/security-advisories/working-with-global-security-advisories-from-the-github-advisory-database/about-the-github-advisory-database),
  [nvd.nist.gov](https://nvd.nist.gov/), [osv.dev](https://osv.dev/),
  [attack.mitre.org](https://attack.mitre.org/) (for TTP),
  [jsonlines.org](https://jsonlines.org/), [cisa.gov/sbom](https://www.cisa.gov/sbom),
  [yaml.org](https://yaml.org/), [toml.io](https://toml.io/),
  plus tool repos for OSV-Scanner and Syft.

- `validate.yaml` coverage gate raised from `--cov-fail-under=0` to
  `--cov-fail-under=70`. Project-wide coverage is 100%.
- `src/gha_sec_feed_eval/__main__.py` wired to `cli.main` (was a
  `NotImplementedError` placeholder during scaffold).

- **Dependabot now groups updates per ecosystem into a single weekly PR**
  ([docs](https://docs.github.com/en/code-security/dependabot/dependabot-version-updates/configuration-options-for-the-dependabot.yml-file#groups)).
  `pip` updates roll up under a `python-deps` group; `github-actions`
  updates roll up under a `github-actions` group. Pattern `"*"` matches
  every package in scope. Reduces weekly PR churn from up to N per
  ecosystem to 2.

- **README follows the qte77 doc-structure canon**: one-line tagline, badges
  ordered License → Version → CI with the Version badge linked to
  `CHANGELOG.md`, and `What` / `How` / `Why` / `Refs` / `License` sections.
  The pipeline diagram, CLI reference and contracts table moved out to the
  linked `docs/` pages.

- Claude Code `.claude/settings.json` sets `BASH_MAX_OUTPUT_LENGTH` to `15000` and `CLAUDE_AUTOCOMPACT_PCT_OVERRIDE` to `50` ([docs](https://code.claude.com/docs/en/env-vars))

- Devcontainer Node feature pinned to `"version": "24"` (was the feature default, `lts`), so the dev environment matches the Node 24 estate target.

- Workflow pin comments name the exact tag of the pinned SHA: the four `github/codeql-action`
  pins read `# v4.39.3` instead of `# v4`, and the `actions/upload-artifact` pin in `eval.yaml`
  reads `# v7.0.2` instead of `# v6.1.0` (the SHA was already v7.0.2). SHAs are unchanged;
  zizmor's `ref-version-mismatch` findings drop from 5 to 0.

- `AGENTS.md` is the only agent instruction file: the `CLAUDE.md` link to it is removed. Claude Code
  loads `AGENTS.md` by itself from 2.1.277 on, and from 2.1.281 on in sessions with telemetry off

- Behaviour change: a `feed_url` that redirects to a host outside the list in `http_client.py`, or
  to a URL without https, now fails. Before, the redirect was followed.
- Behaviour change: a URL with a user name or a port other than 443 is refused, also on a listed host.
- `make lint` also checks the formatting and `make test_cov` needs at least 70% coverage, as in CI.

- Behaviour change: every row with `kev: true` counts as actively exploited, not only rows with source
  `cisa-kev`. KEV-listed rows from other sources score up to 2.0 higher, so their
  `priority_category` can change too, for example to `act_now`. Rows with source `cisa-kev`
  keep their score.
- The output format version (`schema_version` in `priority-meta.json`) is 2.0.0, for two reasons: the
  scores of KEV-listed rows changed, and the field `input_schema_version` is gone (see Removed).

### Removed

- `tests/test_smoke.py` placeholder (deleted in the models.py red
  commit, replaced by real round-trip + strict-validation tests per
  the non-trivial-tests-only rule).

- `.devcontainer/`: the polyforge-orchestrator host devcontainer replaces per-repo devcontainers. A
  Codespace opened on this repo alone uses GitHub's default image and runs no setup; run
  `make setup` by hand there. Its Python and Node images, `UV_LINK_MODE=copy`, the Python
  extensions and `python.defaultInterpreterPath` are not carried over to this repo.

- The SBOM workflow (`sbom.yaml`) and the SBOM files it committed to `docs/SBOM/`.
  GitHub exports a current SBOM of the repository from the dependency graph on request.
  The SBOM attached to each release and its attestation stay (`publish-release.yaml`).

- Breaking change: `priority-meta.json` no longer has the field `input_schema_version`. It dates from when
  only one feed version was accepted, and it said 1.0.0 whatever was read. Each row in `priority.jsonl` carries
  its own `schema_version`, and `accepted_c1_schema_versions` lists the versions that are accepted.

### Fixed

- `eval-dispatch.yaml`: the `call_eval` job grants `contents: read`, which the called
  `eval.yaml` job needs; with `permissions: {}` at workflow level the caller granted none
  (CodeFactor `workflow-call-permissions`). The wrapper has no runs on record, so no failed run was
  observed.

- `setup_uv` and `setup_lychee` now fail when their install fails. Each recipe runs as one shell
  (`.ONESHELL`), so its status used to be that of its last `echo`. `setup_uv` saves the uv
  installer to a temporary file before running it, so a failed download is caught too.

- A failed download of the feed or of an EPSS score now ends with one `error:` line and exit code 2
  instead of a traceback and exit code 1. This includes a response that breaks off, is not valid
  UTF-8 or is JSON of an unexpected shape. One failed lookup still stops the run.
- `docs/categories.md`: keywords are matched against `refs` only, and `priority_thresholds` has no
  effect at present.
- The release notes for v0.1.0 no longer lose their first lines: an earlier fragment contained the
  marker at which scriv inserts new entries.

- `docs/architecture.md` and `docs/GLOSSARY.md` named outdated schema versions; they now refer to
  `docs/contracts.md`.

### Security

- All `uses:` SHA-pinned to full-length commit hashes. New action SHAs
  resolved fresh at scaffold time:
  `step-security/harden-runner@9af89fc7…` (v2.19.4),
  `reviewdog/action-actionlint@6fb7acc9…` (v1.72.0),
  `aquasecurity/trivy-action@ed142fd0…` (v0.36.0),
  `google/osv-scanner-action@9a498708…` (v2.3.8),
  `gitleaks/gitleaks-action@e0c47f4f…` (v3.0.0),
  `actions/attest-build-provenance@a2bbfa25…` (v4.1.0),
  `anchore/sbom-action@e22c3899…` (v0.24.0).
- `tag-release.yaml` creates the annotated `v*` tag on the signed squash commit on `main`.
  The tag object itself is not signed.

- **Bumped four locked dependencies with known advisories**: anyio 4.13.0 -> 4.14.2,
  certifi 2026.5.20 -> 2026.10.18, pydantic-settings 2.14.1 -> 2.16.0, urllib3 2.7.0 -> 2.8.0.
  OSV listed 13 entries (GHSA and PYSEC, some duplicates) against the old pins; the new lock has
  none. `[tool.uv] exclude-newer`
  rolled from 2026-06-01 to 2026-10-19 so the fixed releases resolve; every other pin is unchanged.

- wcmatch 10.1 -> 11.2 (with bracex 2.6 -> 3.2) in uv.lock for GHSA-53pm-wgxf-c6qf (ReDoS,
  medium), which failed osv-scan. `[tool.uv] exclude-newer` moves from 2026-10-19 to
  2026-10-23 so that resolution can see wcmatch 11.2 (released 2026-10-22); the same cap made
  Dependabot's update runs of 2026-11-20 and 2026-11-21 fail with `dependency_file_not_resolvable`.
  uv 0.13.7 wrote the lock, which also moves `revision` 3 -> 5 and adds `default-groups` to the
  project entry; an older uv may rewrite both.

- harden-runner blocks outbound connections to unlisted hosts in `actionlint`, `codeql`,
  `gitleaks`, `trivy` and `validate`. The host lists come from run logs, with and without warm
  caches. `eval`, `links-fail-fast`, `bump-my-version`, `tag-release` and `publish-release` stay on
  `audit`; each file says why.

- Every redirect must pass the same https and host check as the first URL before it is followed.
