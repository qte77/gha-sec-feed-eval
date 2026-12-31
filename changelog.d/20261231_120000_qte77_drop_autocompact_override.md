### Changed

- `.claude/settings.json` no longer sets `CLAUDE_AUTOCOMPACT_PCT_OVERRIDE`:
  with the user-level `CLAUDE_CODE_AUTO_COMPACT_WINDOW=200000` it made
  compaction fire at about 100K tokens
