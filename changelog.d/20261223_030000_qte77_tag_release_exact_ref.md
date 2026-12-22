### Fixed

- `tag-release.yaml` looks up the exact tag name (`git/ref/tags/`), so a
  longer tag such as `v0.1.10` or `v1.0.0-rc1` no longer stops the release of
  `v0.1.1` or `v1.0.0`. Any lookup error other than "not found" now stops the
  run.
