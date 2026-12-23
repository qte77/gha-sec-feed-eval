### Security

- A feed row whose `id` is longer than 200 characters is rejected; the run stops
  with an error and exit code 2.
- EPSS lookups have a total time budget of 5 minutes. Past it the run stops with
  an error and exit code 2 instead of running until the job is cancelled.
