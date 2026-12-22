### Security

- `publish-release` accepts only a tag of the form `vMAJOR.MINOR.PATCH` whose commit is on `main`.
  It checks for an existing release before the attestations, and `gh release create --verify-tag`
  fails instead of creating a missing tag.
