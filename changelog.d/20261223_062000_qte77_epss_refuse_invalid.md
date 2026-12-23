### Fixed

- An EPSS answer whose score is not a number from 0 to 1 (nan, infinite, out
  of range, a JSON boolean) or is too large for a float stops the run with one
  error line naming the row and exit code 2, writing no output. Before, the run
  ended in a traceback with exit code 1.
