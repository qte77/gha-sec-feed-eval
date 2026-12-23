### Security

- A feed row whose `id` is longer than 200 characters is rejected; the run stops
  with an error and exit code 2.
- EPSS lookups have a total time budget of 5 minutes. After it no new lookup
  starts and the run stops with an error and exit code 2.
- A feed row that fails validation now names the failing fields and error
  types in the error line, without their values.
