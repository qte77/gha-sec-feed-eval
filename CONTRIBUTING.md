# Contributing to gha-sec-feed-eval

Shared technical workflow for human contributors and AI agents.
[README.md](README.md) covers project overview;
[AGENTS.md](AGENTS.md) carries AI-agent-only behavioural rules;
this document is the single source of truth for **how** to make
changes that pass CI and land cleanly on `main`.

## Quickstart

```bash
make setup        # uv if missing, then uv sync (default groups: dev + test)
make help         # canonical command list — every recipe with one-liner
make validate     # CI gate (lint + types + complexity + lint_md + lint_links + test_cov)
```

Every command in this document is discoverable via `make help`. If this
file disagrees with `make help`, `make help` wins.

## Test conventions

- **Mock external I/O.** The C1 feed fetch and EPSS live fetch are
  exercised only via fixtures (`tests/fixtures/feed-min.jsonl`,
  `tests/fixtures/feed-edge.jsonl`). HTTP boundary code never runs in
  unit tests.
- **Offline mode (`GSFE_OFFLINE=1`)** is the test default —
  `http_client.get()` raises if called. Tests asserting offline behaviour
  rely on this.
- **Network tests are opt-in.** Tag live external calls with
  `@pytest.mark.network`; they are excluded from `make test` by default
  and opt-in via `pytest -m network`.

## Commit + PR conventions

- **[Conventional Commits](https://www.conventionalcommits.org/)** for
  every commit message and PR title:
  `feat`, `fix`, `chore`, `docs`, `refactor`, `test`, `style`, `ci`, `perf`.
- **Topic-grouped commits.** One logical concern per commit; tests and
  implementation co-committed unless using strict TDD
  (red → green → optional refactor, one commit per phase).
- **Touch only task-related code.** Bug fixes don't carry surrounding
  cleanup; refactors are their own PR.
- **PRs are squash-merged** (signed via GitHub web-flow). Each PR's
  topic commits collapse into a single tidy commit on `main`.

## Branch protection + GHA workflows

- **Direct pushes to `main` are blocked** by branch protection. All
  changes land via PR + squash-merge.
- **Tags on `v*` can't be deleted or moved** (tag rules, private
  security-posture repo rule `03`). The `tag-release.yaml` workflow
  creates them via the GitHub API on the squash commit, which GitHub
  signs; the tag object itself is not signed.
- **Pin every `uses:` to a full-length commit SHA** in any new or
  edited workflow (e.g. `actions/checkout@de0fac2e…`). Allowlisted
  actions are documented in the private security-posture repo's mandatory-actions allowlist file.

## Changelog fragments

`CHANGELOG.md` is owned by [scriv](https://github.com/nedbat/scriv).
Each PR adds **one fragment** under `changelog.d/`; no PR ever
hand-edits `CHANGELOG.md`. This eliminates the parallel-PR conflict
that hits every cross-cutting change.

```bash
make changelog_new        # creates + stages changelog.d/<topic>.md
                          # edit it: ### Added | ### Fixed | ### Security + one bullet
make changelog_preview    # preview the assembled next-release entry (scriv print)
```

A fragment file looks like:

```markdown
### Added

- One-sentence description of the change (#PR-number). Optional second
  sentence with motivation or non-obvious context.
```

## Release flow (3-workflow split)

1. **Bump + collect fragments + open PR.**
   `gh workflow run bump-version.yaml -f bump_type=minor` → the shared
   `qte77/.github` bump workflow runs `bump-my-version --no-commit --no-tag`
   (`pyproject.toml` + README badge), `uv lock` (this package's version in
   `uv.lock`) and `scriv collect` (`changelog.d/` into `CHANGELOG.md`), makes
   one signed commit through the API on a `bump-*` branch and opens a release
   PR with `GITHUB_TOKEN`.
2. **Approve the checks, then squash-merge the release PR.**
   GitHub documents that a PR opened by a workflow with `GITHUB_TOKEN` gets
   its `pull_request` runs in an approval-required state: open the release PR
   and select **Approve workflows to run** in the merge box
   ([events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request)).
   The PR has one commit, so the squash subject defaults to its
   `Bump version: X -> Y`; set it to `chore(release): vX.Y.Z` when merging.
   `tag-release.yaml` triggers on push-to-`main` paths:`pyproject.toml`,
   diffs the version line, creates the annotated `v{new}` tag against
   the main commit via `POST /repos/.../git/tags`.
3. **Publish release.**
   `gh workflow run publish-release.yaml` → extracts notes from the
   `## [X.Y.Z] - DATE` block in `CHANGELOG.md`, creates the GitHub Release,
   runs Syft SBOM + `attest-build-provenance` on the source tarball.

`bump-my-version` no longer touches `CHANGELOG.md` (scriv owns it).

The bump run starts with `step-security/harden-runner` from the shared
workflow, with `egress-policy: audit`: outbound connections are logged, and
no host list of ours is enforced. Block mode needs the host list from a bump
run's log first (#68).

## Documentation pointers

- **[`docs/architecture.md`](docs/architecture.md)** — module map, data
  flow, boundary failure policy
- **[`docs/contracts.md`](docs/contracts.md)** — C1 input + C2 output specs
- **[`docs/scoring.md`](docs/scoring.md)** — priority formula + cve-sentry
  citation
- **[`docs/categories.md`](docs/categories.md)** — default ecosystems +
  consumer override guide
- **[`docs/consumer-guide.md`](docs/consumer-guide.md)** — reusable
  workflow integration
- **[`docs/refresh-vendored-data.md`](docs/refresh-vendored-data.md)** —
  ATT&CK + D3FEND refresh runbook
- **[`AGENTS.md`](AGENTS.md)** — AI agent behavioural rules
- **[`README.md`](README.md)** — project overview, quickstart
