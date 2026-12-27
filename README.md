# open-web-fingerprints

![OWF](docs/assets/owf.svg)

Open registry and toolkit for cataloguing web technologies and infrastructure
and the fingerprints used to identify them.

Status: **early development**. The local pipeline works end to end for nine
upstream sources (Wappalyzer-format lists, Rapid7 Recog, nuclei, OpenTechalyzer, FingerprintHub,
wafw00f, cdncheck, WhatWeb) and for the project's own rules (`curated/*.yaml`, source
`owf-curated`): import, diff, SQLite storage, JSON export. See
[AGENTS.md](AGENTS.md) for goals, architecture and roadmap.

## What it is

Two programs that share one JSON format:

| Program | Purpose | Needs |
|---|---|---|
| `owf` | Builds the **registry**: imports fingerprint rules from upstream projects, merges overlaps, keeps provenance, tests the rules, exports JSON. | SQLite file (`owf.db`), `git` for `refresh` |
| `owfscan` | **Scans sites** with the rules of an export: technologies with evidence, links, domains, social profiles, contacts. GET requests only, no database (except `batch` and `bot`). | an export (`registry.json`) |

Typical flow: `owf init` → `owf source refresh --all` → `owf export` → `owfscan scan`.

## Development

Requires Go 1.25+, [golangci-lint](https://golangci-lint.run) and
[lefthook](https://github.com/evilmartians/lefthook).

```sh
make hooks   # install git hooks
make check   # fmt, vet, lint, test
make build   # builds bin/owf
```

## Quick start

```sh
make build                                              # bin/owf and bin/owfscan
bin/owf init                                            # creates owf.db
bin/owf source refresh --all                            # download and import every source
bin/owf export --include-unreviewed -o registry.json    # internal use; see redistribution below
bin/owfscan scan example.org --registry registry.json -e
```

`--db` or `OWF_DB` selects the database file. `refresh` needs `git` and downloads one
commit of one branch (only the directories the extractor uses) into `~/.cache/owf/snapshots`
(`--cache` or `OWF_CACHE`). Imported data is `unreviewed`: exports refuse it unless you pass
`--include-unreviewed` (the file says so). Record a decision with
`owf source review <source> --redistributable yes --note "..."`
(see [docs/redistribution.md](docs/redistribution.md)).

## `owf`: the registry

### Set up and import

| Command | What it does |
|---|---|
| `owf init` | Creates the SQLite registry and applies migrations. |
| `owf source list` / `info <slug>` | Lists sources and shows one (licence, revision, review status). |
| `owf source refresh <slug>` / `--all` | Fetches a pinned commit with git and imports it. `--dry-run` shows the diff only; `--revision <sha>` pins a commit. |
| `owf import <slug> --snapshot DIR --revision SHA` | Imports a checkout you made yourself. |
| `owf source review <slug> --redistributable yes\|no --note "..."` | Records the legal decision for a source. |

### Browse and curate

| Command | What it does |
|---|---|
| `owf stats` | Counts of technologies, fingerprints, sources, health. |
| `owf technology list` / `show <slug>` | Browses technologies with their fingerprints and relationships. |
| `owf technology set <slug>` | Sets website, description, vendor or the generic mark. |
| `owf vendor list` / `show` / `set` | Browses vendors; `list --uncurated` shows names that are still guesses. |
| `owf conflict detect` / `list` / `show` | Finds and shows identity candidates across sources. |
| `owf conflict propose` / `resolve` | Opens a candidate by hand; merges or keeps records separate (`--dry-run` first). |

### Test and review rules

| Command | What it does |
|---|---|
| `owf fingerprint list` | Lists rules (`--technology nginx`). |
| `owf fingerprint validate` | Semantic checks on all stored records. |
| `owf fingerprint test validation/cases --apply` | Runs test cases and stores the evidence (`health: ok` needs a passing positive and negative test; see [docs/validation.md](docs/validation.md)). |
| `owf fingerprint lint` | Static check for rules likely to match too much. |
| `owf fingerprint correct <id> --field F --value V --reason "..."` | Reviewed fix of a rule the source got wrong; survives refreshes. |
| `owf fingerprint deprecate <id>` | Switches off a rule that matches far more than its product. |
| `owf probe list` / `review` | Lists and approves the paths that active probes need (a maintainer decision). |

### Export and companion datasets

| Command | What it does |
|---|---|
| `owf export -o registry.json` | Schema-validated JSON with manifest and hash; refuses unreviewed sources without `--include-unreviewed`. |
| `owf verify registry.json` | Checks a file against the schema and its manifest. |
| `owf vuln build` | Builds `vulnerabilities.json` from NVD files (and CISA KEV) you downloaded. Used by `owfscan --vulns`. See [docs/vulnerabilities.md](docs/vulnerabilities.md). |
| `owf lifecycle build` | Builds `lifecycle.json` from endoflife.date. Used by `owfscan --lifecycle`. See [docs/lifecycle.md](docs/lifecycle.md). |

## `owfscan`: scanning sites

Scan only sites you are allowed to scan. Non-public addresses are refused, `robots.txt`
is honoured, and active probes run only if approved **and** requested with `--active`.

### One site

| Command | What it does |
|---|---|
| `owfscan scan <site> --registry registry.json -e` | Technologies with evidence, links, domains, social profiles, contacts. Useful flags: `--depth N`, `--json`, `--vulns`, `--lifecycle`, `--checks`, `--site-files`, `--delivery`, `--jarm`, `--browser`, `--screenshot FILE`, `--active`. |
| `owfscan links <site>` | Links of a page and the domains they point to. |
| `owfscan social <site>` | Social profiles, emails and phone numbers the page publishes. |
| `owfscan observe <site>` | What the rules read: headers, cookies, favicon hashes, DNS, TLS (JSON). |
| `owfscan extract --url URL page.html` | The same extraction on saved HTML, offline. |
| `owfscan friends <site>` | Domains linked from the home page that link back. |
| `owfscan related <site>` | Domains that may share the owner, with the evidence. |

### Working on results

| Command | What it does |
|---|---|
| `owfscan report result.json` | HTML report (no script, deterministic). |
| `owfscan sbom result.json` | CycloneDX 1.5 document of the detected technologies. |
| `owfscan export result.json` | CSV or SARIF view of a result. |
| `owfscan diff a.json b.json` | What appeared, went away or changed between two scans. |
| `owfscan mcp` | Serves the tool `scan_site` to an AI assistant over stdio. |
| `owfscan config init\|show\|path` | Manages `~/.config/owf/owfscan.toml` (limits and default lists). |

### Many sites

| Command | What it does |
|---|---|
| `owfscan batch run LIST --registry registry.json` | Scans the home page of each site into a SQLite file; stop with Ctrl-C and resume. |
| `owfscan batch status` | Progress and the reasons of failures. |
| `owfscan batch export` | Results as CSV, JSONL or SARIF. |
| `owfscan batch rules` | Sites matched by each rule (where to look, not a change of health). |
| `owfscan stats` | Aggregates of a batch or a crawl (`--bot bot.db`); `--html FILE` writes a summary page (no site-level data). |
| `owfscan cluster` | Sites that share an analytics ID or a certificate organization. |

### Crawler (`owfscan bot`)

A frontier of domains in SQLite (`bot.db`), home pages only. It refuses to start without a
block list unless `--no-filter`. Details: [docs/bot.md](docs/bot.md).

| Command | What it does |
|---|---|
| `owfscan bot seed LIST` | Adds domains (one per line, or `rank,domain`). |
| `owfscan bot run --registry registry.json` | Claims, scans, records and discovers new domains. Stop with Ctrl-C or the `<db>.stop` file; resumable. |
| `owfscan bot status [--json]` | Domains per state (queued, done, failed, blocked), due now, hosts in backoff, who is running. Can be run while `bot run` is active. |
| `owfscan bot requeue DOMAIN\|--failed` | Puts failed domains back in the queue. |
| `owfscan bot exclude add\|list\|remove` | Leaves a domain out on request. |
| `owfscan bot filter refresh\|list\|check\|add\|remove` | Manages the block lists (none is shipped). |
| `owfscan bot unblock DOMAIN` | Lifts a block caused by repeated DNS failures. |
| `owfscan bot rediscover` | Adds external domains from stored results; sends no request. |

### Static site (`owfscan site build`)

Builds a browsable site from what a crawl (or batch) collected. No request is sent; the output is
plain HTML (no script) that any static server can host.

```sh
owfscan site build --bot bot.db -o public            # aggregates and lists of domains
owfscan site build --bot bot.db -o public --sites    # also one report page per site
```

| Page | Content |
|---|---|
| `index.html` | headline numbers, most used technologies, links |
| `stats.html` | the statistics (technologies, categories, headers, TLS, third parties...) |
| `technologies/` | ranking, by letter (`az/a/`), one page per technology with versions and the sites using it |
| `categories/` | categories and the technologies in each |
| `sites/` | sites grouped by first letter (`a/` ... `z/`, `0-9/`, `other/`), paged |
| `tld/` | sites grouped by top-level domain |
| `sites/<letter>/<domain>.html` | the report of one site (only with `--sites`) |
| `method.html` | how the data was collected, limits, registry notice |

`--sites` publishes what each site showed on its home page: check the legal state of your export
first (the registry notice is printed on every page). Details: [docs/owfscan.md](docs/owfscan.md#building-a-site-owfscan-site-build).

User guide: [docs/owfscan.md](docs/owfscan.md); design and decisions: [docs/scan.md](docs/scan.md).
Every command has `--help`.

## More documentation

[docs/domain-model.md](docs/domain-model.md), [docs/sources.md](docs/sources.md),
[docs/validation.md](docs/validation.md), [docs/redistribution.md](docs/redistribution.md).

## As a Go module

The module is `github.com/matteoredaelli/open-web-fingerprints`. Three packages are meant to
be imported (everything under `internal/` is not):

- [`scan`](scan): the Go types of a scan result (`owfscan scan --json`);
- [`scan/client`](scan/client): the scanner as a Go library, the same code as `owfscan`
  (see [docs/owfscan.md](docs/owfscan.md#using-the-scanner-from-go));
- [`schemas`](schemas): the embedded JSON Schemas and functions that validate a registry
  export, a scan result or a file of validation cases.

```go
import (
	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)
```

The programs install with `go install github.com/matteoredaelli/open-web-fingerprints/cmd/owf@latest`
(and `.../cmd/owfscan@latest`). There is no tagged release yet: the formats are drafts (0.x)
and may change.

## License

GPL-3.0-or-later (see [LICENSE](LICENSE)) for everything the project writes: the
programs, the Go packages (`scan` and `schemas` included: a program that imports them
is subject to the GPL when distributed), the JSON Schemas, the documentation and the
validation cases. This is the maintainer's decision, one licence for code and data.

Third-party fingerprint data keeps its original license; provenance and licensing are
tracked per source, and the redistribution status of each source is a separate decision
(`owf source review`, see [docs/redistribution.md](docs/redistribution.md)).
