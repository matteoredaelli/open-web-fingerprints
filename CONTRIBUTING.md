# Contributing

- Open an issue before large changes; design decisions are documented in AGENTS.md.
- Run `make hooks` once, and `make check` before opening a pull request.
- Add tests for parsing, normalization, deduplication and validation. Tests must
  use pinned fixtures, never live network access.
- When adding or refreshing an upstream source, document its license and provenance.
- A rule for a technology the sources lack goes in `curated/*.yaml` (format in
  docs/sources.md, "Curated rules"). Search `registry.json` by pattern first: the product
  is often there under another name. Every regex rule needs a `basis` and a `match` and
  a `nomatch` example; `go test ./internal/extractor/curated` checks them.
- Active probes must be safe and non-destructive.
- Sign-off: by contributing you agree your work is licensed under GPL-3.0-or-later.
