### Removed

- Breaking change: `priority-meta.json` no longer has the field `input_schema_version`. It dates from when
  only one feed version was accepted, and it said 1.0.0 whatever was read. Each row in `priority.jsonl` carries
  its own `schema_version`, and `accepted_c1_schema_versions` lists the versions that are accepted.
  The output format version goes from 1.2.0 to 2.0.0, because a removed field is a breaking change.
