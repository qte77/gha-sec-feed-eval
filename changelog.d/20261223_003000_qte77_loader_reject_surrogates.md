### Fixed

- A feed row with an unpaired surrogate escape (such as `\ud800`) in any field now stops the run
  with one `error:` line and exit code 2. Before, it passed the loader and the run ended later with a
  traceback, exit code 1 and no output.
