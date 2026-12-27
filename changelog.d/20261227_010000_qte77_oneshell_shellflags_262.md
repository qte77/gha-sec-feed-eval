### Fixed

- `Makefile`: recipes run with `.SHELLFLAGS := -ec`. Under `.ONESHELL` make checked only a
  recipe's last command, so `make changelog_release` without `VERSION` printed the hint and still
  ran `scriv collect --version` with no value; now the first failing command stops the recipe
  (qte77/qte77#262).
