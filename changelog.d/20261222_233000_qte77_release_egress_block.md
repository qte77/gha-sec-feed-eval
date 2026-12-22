### Security

- `tag-release` and `publish-release` refuse network hosts that are not on their list
  (`egress-policy: block`). The lists come from the agent logs of the v0.1.0 runs.
  `bump-my-version` stays on `audit` until it has run once.
