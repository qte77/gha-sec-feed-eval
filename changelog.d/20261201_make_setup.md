### Added

- `make setup`: the standard entry point that the polyforge host runs for the repos in its
  workspace; here it runs `setup_dev` (uv if missing, then `uv sync`). This repo is not in the
  host's `config/repos.conf`, so run `make setup` by hand after cloning.

### Removed

- `.devcontainer/`: the polyforge-orchestrator host devcontainer replaces per-repo devcontainers. A
  Codespace opened on this repo alone uses GitHub's default image and runs no setup; run
  `make setup` by hand there. Its Python and Node images, `UV_LINK_MODE=copy`, the Python
  extensions and `python.defaultInterpreterPath` are not carried over to this repo.

### Fixed

- `setup_uv` and `setup_lychee` now fail when their install fails. Each recipe runs as one shell
  (`.ONESHELL`), so its status used to be that of its last `echo`. `setup_uv` saves the uv
  installer to a temporary file before running it, so a failed download is caught too.
