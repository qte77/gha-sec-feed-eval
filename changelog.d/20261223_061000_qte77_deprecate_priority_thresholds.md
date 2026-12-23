### Deprecated

- `priority_thresholds` in the categories file is optional now and still
  ignored. A file that sets it prints a warning, also as a workflow
  annotation; the next minor release will reject it. The shipped
  `categories/default.yaml` no longer has it. v0.1.0 still requires the
  field.
