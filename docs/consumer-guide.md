---
title: Consumer integration guide
purpose: How a consumer wires the reusable eval.yaml workflow into its own scheduled workflow and consumes the C2 output.
created: 2026-06-01
updated: 2026-12-23
category: technical
---

## Minimal caller

```yaml
name: security-triage

on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch:

permissions: {}

jobs:
  eval:
    uses: qte77/gha-sec-feed-eval/.github/workflows/eval.yaml@v0.2.0
    permissions:
      contents: read
    with:
      eval_ref: v0.2.0   # REQUIRED — must equal the @ref in `uses:` above
```

All other inputs are optional:

| Input | Default | Meaning |
|---|---|---|
| `feed_url` | `https://raw.githubusercontent.com/qte77/gha-sec-feed/main/data/feed.jsonl` | C1 JSONL feed to evaluate |
| `categories_file` | `""` (shipped defaults) | Categories YAML path — see [Categories override](#categories-override) |
| `output_dir` | `./data` | Where the C2 files are written before upload |
| `eval_ref` | — (required) | Ref of this repo to check out and run |

## Why `eval_ref` must match `uses:`

The reusable workflow checks out `qte77/gha-sec-feed-eval` at `eval_ref`
and runs the evaluator from that checkout. It can't infer its own ref:
inside a reusable workflow, `github.workflow_ref` resolves to the
*caller's* ref, so deriving it would run a stale or wrong evaluator.
Keep both refs identical — when Dependabot or a human bumps one, bump
the other in the same commit.

The run checks this: right after the checkout it compares the commit
`eval_ref` resolves to with `job.workflow_sha`, the commit of the
called workflow. If they differ, it stops with an error naming both
commits. A tag and the commit it points to count as the same ref,
because GitHub documents `job.workflow_sha` as a commit SHA
([job context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context)).
Where the context is empty (GitHub Enterprise Server does not provide
it), the run logs a warning and goes on unchecked.

If you pin a branch instead of a tag or SHA, use "Re-run all jobs"
after the branch moved: "Re-run failed jobs" keeps the first attempt's
workflow commit while `eval_ref` resolves to the new one, so the check
fails
([re-run behavior](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#behavior-of-reusable-workflows-when-re-running-jobs)).

## Outputs

| Output | Meaning |
|---|---|
| `relevant_count` | Number of C2 rows (lines in `priority.jsonl`); malware advisories are not counted |
| `priority_artifact` | Artifact ID of the uploaded `priority-output` artifact |

The `priority-output` artifact contains `priority.jsonl` (C2 rows),
`priority-meta.json` (run metadata) and `REPORT.md` (Act-Now /
This-Week / Monitor view). Schemas: [`docs/contracts.md`](contracts.md).

Malware advisories (`source` `ghsa-malware`, C2 2.2.0 and later) are not
scored and not in `priority.jsonl`. Their number is the length of the
`malware` list in `priority-meta.json`; REPORT.md shows them in their own
section. The feed does not emit them yet. See
[Malware advisories](contracts.md#malware-advisories).

## Consuming the artifact downstream

```yaml
  triage:
    needs: eval
    if: needs.eval.outputs.relevant_count != '0'
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: priority-output
          path: ./priority
      - name: Show Act-Now rows
        run: jq -c 'select(.priority_category == "act_now")' ./priority/priority.jsonl
```

Pin third-party actions to a full commit SHA in real workflows; the tag
above keeps the example short.

## Categories override

`categories_file` is a path resolved inside the job workspace, which
holds the **evaluator's** checkout at `eval_ref` — not the caller's
repo. A file that lives only in the consumer repo is therefore not
reachable from the reusable workflow today. Options:

- Use the shipped defaults (leave `categories_file` empty).
- Run the standalone CLI in your own job, where your checkout is
  present, and pass `--categories-file path/to/yours.yaml`.

File shape and override patterns: [`docs/categories.md`](categories.md).

## Network access

The eval job runs `step-security/harden-runner` with `egress-policy: audit`:
outbound connections are logged, and no host list of ours is enforced. The
harden-runner agent still blocks addresses on its vendor's own blocklist. We
do not use `block` here because one host missing from the list would fail the
job in every consumer repo.

The evaluator checks each URL before it requests it: the URL must be `https`,
on a host listed in
[`http_client.py`](../src/gha_sec_feed_eval/http_client.py), on the default
port (443) and without a user name. Any other `feed_url` is rejected. Every
redirect gets the same check before it is followed, so a `feed_url` that
redirects to a host outside the list fails too.

The evaluator's error messages, `priority-meta.json` (`input_source`) and
`REPORT.md` show the `feed_url` without its query string or user part, so a token
there does not reach the artifact. The runner itself still prints the input in
full in the workflow log (under the job's inputs and the step's environment), so
don't pass a secret in `feed_url`. A token in the path would show everywhere.

## Limits

- A response over 20 MB stops the run with an error and exit code 2.
- A feed row whose `id` is longer than 200 characters stops the run with an
  error and exit code 2.
- EPSS lookups for rows without a score have a budget of 5 minutes in total:
  no new lookup starts after that, and the run stops with an error and exit
  code 2, writing no output. A lookup already running can take longer, since
  its 30 s timeout applies to each read, not to the whole request.
- An EPSS lookup that fails, an answer that cannot be read, or a score that
  is not a number from 0 to 1 stops the run with an error naming the cause
  and exit code 2, writing no output.
- The eval job stops after 10 minutes.

## Compatibility

- Pin to a released tag (or SHA); `main` may change without notice.
- The C2 schema version is declared per run in
  `priority-meta.json.schema_version`; additive changes bump the minor,
  breaking changes the major. Changed score values with the same fields count
  as a minor bump.
- Accepted C1 schema versions are listed in
  [`docs/contracts.md`](contracts.md).
