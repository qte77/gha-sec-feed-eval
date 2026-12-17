### Changed

- `make lint` also checks the formatting and `make test_cov` needs at least 70% coverage, as in CI.

### Fixed

- A failed download of the feed or of an EPSS score now ends with one `error:` line and exit code 2
  instead of a traceback and exit code 1. This includes a response that breaks off. One failed
  lookup still stops the run.
- `docs/categories.md`: keywords are matched against `refs` only, and `priority_thresholds` has no
  effect at present.
- The release notes for v0.1.0 no longer lose their first lines: an earlier fragment contained the
  marker at which scriv inserts new entries.

### Security

- Redirects must pass the same https and host check as the first URL, at every step. Before, a
  redirect could lead to any host, also without https. A `feed_url` that redirects to a host outside
  the list now fails.
