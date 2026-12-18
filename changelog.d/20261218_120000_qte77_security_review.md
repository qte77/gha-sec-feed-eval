### Changed

- A download over 20 MB stops the run with an error and exit code 2, and the eval job stops after
  10 minutes.
- The eval job installs exactly what `uv.lock` lists and fails if the lock file is out of date. The
  versions of uv and of the build backend no longer change between runs.

### Fixed

- A line separator character inside a description (U+2028, U+2029 or U+0085) no longer stops the
  whole run with an "invalid JSON" error.

### Security

- An id from the feed can no longer add headings, links, HTML or mentions to `REPORT.md`, parameters
  to the EPSS request, or workflow commands to the job log. An id with characters other than
  letters, digits and hyphens is shown as code in the report. `priority.jsonl` keeps every id
  unchanged.
- Release notes, source archive and SBOM of a release all come from its tag.
- The eval job does not keep the GitHub token in its checkout.
