### Changed

- Behaviour change: a `feed_url` that redirects to a host outside the list in `http_client.py`, or
  to a URL without https, now fails. Before, the redirect was followed.
- Behaviour change: a URL with a user name or a port other than 443 is refused, also on a listed host.
- `make lint` also checks the formatting and `make test_cov` needs at least 70% coverage, as in CI.

### Fixed

- A failed download of the feed or of an EPSS score now ends with one `error:` line and exit code 2
  instead of a traceback and exit code 1. This includes a response that breaks off, is not valid
  UTF-8 or is JSON of an unexpected shape. One failed lookup still stops the run.
- `docs/categories.md`: keywords are matched against `refs` only, and `priority_thresholds` has no
  effect at present.
- The release notes for v0.1.0 no longer lose their first lines: an earlier fragment contained the
  marker at which scriv inserts new entries.

### Security

- Every redirect must pass the same https and host check as the first URL before it is followed.
