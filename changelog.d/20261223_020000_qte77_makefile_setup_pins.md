### Security

- `make setup_uv` and `make setup_lychee` download pinned releases (uv 0.14.0, lychee 0.24.2) and
  check each download's sha256 before using it.

### Fixed

- `make setup` finds uv right after installing it, also when `~/.local/bin` is not yet on `PATH`.
- `setup_uv` and `setup_lychee` remove their temporary files after a failure or an interrupt.
