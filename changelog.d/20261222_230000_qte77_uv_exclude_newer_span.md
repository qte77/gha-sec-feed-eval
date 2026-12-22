### Changed

- uv refuses packages younger than 3 days (`exclude-newer = "3 days"`) instead of everything released after
  2026-10-23. The fixed date made Dependabot's uv and build-requirement updates fail. Needs uv 0.9.17 or later.
