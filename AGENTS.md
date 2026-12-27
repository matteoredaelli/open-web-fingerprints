# AGENTS.md

Guidance for coding agents working in this repository. Keep it short and true:
update it when a decision changes.

## What this is

An open registry and toolkit that catalogues web technologies and the
fingerprints that identify them. It imports rules from upstream projects,
normalizes them into one model, keeps provenance, reconciles overlaps, tests
rules, and exports language-neutral JSON. The CLI is `owf`; the module is
`github.com/matteoredaelli/open-web-fingerprints`; Go 1.25.

The scanner (`owfscan`: give it a URL, get a structured result with technologies,
links, linked domains and social profiles) is a **separate component** in this
repository: its own binary (`cmd/owfscan`, no database) and public package
(`scan/`). It reads a registry export and applies the rules. Go only, no Python
layer. It makes only `GET`s (the one exception is the opt-in `--jarm`: ten TLS ClientHellos that are never completed, no HTTP), refuses non-public addresses (also after redirects)
and does not run probes. It does not refuse unreviewed sources (it repeats the
export's notice). `internal/matcher` still exists only to test rules offline; the scanner
may reuse its code, but do not grow the matcher itself into a scanner. Design
and plan: `docs/scan.md`.

## Rules that must hold

- **Provenance is never lost.** Every imported record keeps source, revision,
  original ID and licence. Upstream removal marks provenance `removed_upstream`;
  it never deletes a canonical record. Only a merge deletes.
- **Agreement is not confidence.** Equivalent rules combine into one record with
  several provenance entries; canonical confidence is the *lowest explicit*
  value. Sources that share an ancestor are not independent evidence.
- **`health: ok` needs evidence**: a passing positive and a passing negative
  test, each run labelled with its origin (`upstream_example` when the source's
  own examples). Imports start `unknown`. Never call a rule reliable without tests.
- **Active probes are safe by construction**: explicit path, imported as `draft` with
  `safety_review: pending`, never approved by an extractor or by an agent: approving a
  path is the maintainer's decision (`owf probe review`, with a note). The scanner sends
  a probe only if its path is approved **and** the scan asks for `--active`; it sends
  `GET` only, honours robots.txt with no override, pauses and caps the requests. It never
  exploits and never authenticates. Out of scope: exploit code, and CVE,
  vulnerability, misconfiguration and default-login *templates* (no check that tests a site
  for a flaw). Looking up the detected version in advisories from the user's own feeds is in
  scope (`--vulns`, `docs/vulnerabilities.md`).
- **No verdict on a site, but indices are allowed.** The scanner gives no risk grade, no
  "secure/insecure", no single number for a site. It may give an *index* or an *ordering* (for
  example by CISA KEV, by the feed's CVSS, by end of life, a count of findings of a kind) only
  if the formula is fixed and documented, every component is visible in the result, the source
  of each input is named, and it is labelled a priority index, not a measure of security.
  Technology confidence stays the lowest explicit value (agreement does not raise it).
- **An advisory is not a verdict.** `--vulns` says which published advisories list a detected
  version as affected, with the feed's own severity and KEV flag, each with its source. It never
  says a site is vulnerable, never judges a version it cannot compare, never ships a feed.
- **One licence: GPL-3.0-or-later for all that the project writes** (code, `scan` and
  `schemas` packages, schemas, docs, cases). Decided by the maintainer; do not propose
  a second licence for part of it.
- **Redistribution is guarded.** Sources are `unreviewed` by default;
  `owf export` refuses them unless `--include-unreviewed` (internal use, noted in
  the file). `no` is never exported. Decisions are recorded with
  `owf source review --note`. A repository licence is not proof of the licence of
  its data. The tool records legal decisions; it does not make them.
- **Reviewer decisions survive refreshes**: record status, validation, probe
  review, curated vendors, generic marks, source decisions, resolved conflicts, rule corrections
  (`owf fingerprint correct`: target, pattern or version_extract, kept with the source's value and a reason; the importer
  never corrects a rule by itself).
- **A source cannot overwrite another's content.** The source of a record's first
  provenance entry owns its content; others only add provenance.
- **Do not drop information silently.** Keep the upstream fragment in `raw`,
  count skips in warnings, and prefer skipping a whole unrepresentable rule to
  keeping a weaker one (a partial clause matches more than the original).
- **Extractors are pure.** They read a local snapshot (`fs.FS`) and return data;
  no network, no database, no CLI imports. Unit tests never touch the network.

## Layout

```
cmd/owf/                    thin Cobra CLI; logic lives in internal/
internal/domain             canonical model, IDs (prefix_UUIDv7), semantic key
internal/extractor          Extractor contract, registry, contract tests
  wappalyzer/ recog/ nuclei/ opentechalyzer/ whatweb/  one package per source format
  wafw00f/                                             Python plugins read as data; no attack response
  cdncheck/                                            CNAME domains of CDN/WAF providers (`common` group only; IP ranges not read)
  fingerprinthub/                                      nuclei reading with its own root (nuclei.NewFor)
  curated/                                             the project's own rules (`curated/*.yaml`): strict, every regex rule has a match and a nomatch example and a `basis`
internal/vuln               advisories (CVE) from the user's NVD/KEV files, keyed by CPE vendor:product, matched by version; `owf vuln build`; a dataset apart from the registry (`docs/vulnerabilities.md`)
internal/lifecycle          support dates (endoflife.date) linked to technologies; `owf lifecycle build`; a dataset apart from the registry (`docs/lifecycle.md`)
internal/normalizer         extraction -> domain (IDs, slugs, vendors, defaults)
internal/reconciler         cross-source candidates, alias translation
internal/merge, review      conflict decisions and record merges (atomic)
internal/curate             reviewer edits (vendors)
internal/pipeline           checksum, extract, normalize, validate, diff, store
internal/repository         interface; memory/ and sqlite/ (goose migrations)
internal/validator          semantic checks of records
internal/matcher            offline rule evaluation (rules and groups)
internal/scan/web           links, domains, social profiles, contacts from HTML
internal/scan/thirdparty    other domains the pages load resources from (`third_parties`); marks them with the user's lists; the project ships none (category lists carry NC/SA licences)
internal/scan/fetch         guarded HTTP fetch with redirects, limits, disk cache
internal/scan/observe       page -> matcher observation (favicon hashes, DNS, TLS)
internal/scan/engine        applies a registry to an observation; coverage
internal/scan/checks        `--checks`: header, connection, robots.txt/security.txt and mail-DNS review (fixed code, no verdict on the site, opt-in; at most two extra GETs); also the parsers of `--site-files` (sitemap, ads.txt, llms.txt, humans.txt, feed: at most five GETs) and `--delivery` (http://, www/apex, compression: at most three GETs); all honour robots.txt, keep counts and dates, never addresses or people
internal/scan/scanner       a whole scan: observe, engine, web, result
internal/scan/sbom          CycloneDX view of a result (components with CPE); pure
internal/scan/formats       CSV and SARIF views of results; pure
internal/scan/jarm          JARM TLS fingerprint (port of salesforce/jarm, BSD-3; hash equals the reference's)
internal/scan/mcp           minimal MCP server (JSON-RPC over stdio); `owfscan mcp` gives it one tool, scan_site
internal/scan/bot           crawler (`owfscan bot`): frontier in SQLite with leases, polite transport (rate, robots, backoff), run loop, revisit policy
internal/scan/bot/blocklist block-list parsers (hosts, domains, adblock) and the reversed-label trie; pure
internal/scan/asn           address -> AS number, organization, country from a database file the user gives (iptoasn TSV); none shipped
internal/scan/sitegen       static site from a crawl or batch (`owfscan site build`): stats, technologies, categories, providers, letters, TLDs; per-site reports only with `--sites`; refuses a directory it did not make
internal/scan/providers     cloud and hosting platform of a technology slug (fixed, hand-reviewed list; signals, not where a site runs); used by sitegen
internal/scan/diff          two results -> changes
internal/scan/cluster       batch sites linked by shared keys
internal/scan/rulesuse      sites per rule over a batch
internal/scan/scantest      test export and test site from the source fixtures
internal/validation         test cases, health, static lint
internal/fetch              pinned single-commit git fetch
internal/export             schema-validated JSON with the redistribution guard
internal/builtin            static catalogue of sources and extractors
scan/                       public result types of the scanner
scan/client                 public Go API of the scanner (Scan and its parts); the commands that fetch use only this. Keep it small: it is a promise to consumers
schemas/                    public JSON Schemas (registry, validation cases, scan result, lifecycle, vulnerabilities)
validation/cases/           corpus of cases on real rules
examples/  docs/  testdata under each package
```

## Model in brief

Technology, Vendor, Category, Fingerprint (one observation rule), Relationship,
Source, Snapshot, Provenance, Conflict, Alias. A fingerprint has observation,
target, operator, pattern, `regex_flavor` (`re2` | `ecmascript` | `pcre`),
optional `version_extract`, `role` (`version` for a rule that only reads a version), `group_id` (rules that must hold together), optional
`probe`, confidence, status, validation, provenance, `raw`. Observation types
are an open set. Details: `docs/domain-model.md`.

IDs are opaque and stable (`tech_<uuidv7>`); slugs are unique and never change
once assigned. The registry is SQLite; the public contract is the JSON export
(schema `0.2.0`, draft, with a manifest and content hash). Conflicts and aliases
are not exported.

## Sources (`unreviewed` until a maintainer records a decision)

| Slug | Extractor | Note |
|---|---|---|
| `enthec-webappanalyzer` | wappalyzer | main Wappalyzer-format source |
| `httparchive-wappalyzer` | wappalyzer | fork of the same ancestor, adds ~1.5% |
| `rapid7-recog` | recog | web databases only; new data (favicon md5, title, cookie) |
| `projectdiscovery-nuclei-templates` | nuclei | `http/technologies`; groups and probes |
| `houseofmvps-opentechalyzer` | opentechalyzer | TypeScript literals read as data; `request_host`, probes |
| `0x727-fingerprinthub` | nuclei reading (`fingerprinthub`) | `web-fingerprint/`; md5 and mmh3 favicon hashes; many products others lack |
| `enablesecurity-wafw00f` | wafw00f | Python read as data; WAFs and CDNs; header and cookie rules on the normal response only (attack-payload checks skipped) |
| `projectdiscovery-cdncheck` | cdncheck | MIT; `common` domains as `dns_record` CNAME rules; ambiguous domains skipped |
| `urbanadventurer-whatweb` | whatweb | Ruby `matches` lists read as data (no Ruby run); `:url` clauses are probes |
| `owf-curated` | curated | rules the project writes (`curated/*.yaml`, GPL-3.0-or-later); import with `--snapshot .`; `unreviewed` like the rest |

More sources are planned in `docs/sources-plan.md` (order, licences, what to measure
first; Inoue is excluded: proprietary). Adding a source: extractor package with real fixtures from a pinned revision
and a `testdata/README.md` (licence notice), contract test, catalogue entry in
`internal/builtin`, a short survey in `docs/sources.md`. Measure real overlap
before claiming value. Prefer sources with different data and clear licences.

## CLI

`init`, `source list|info|refresh|review`, `import`, `technology list|show|set`,
 `vendor list|show|set`, `fingerprint list|validate|test|lint|correct|deprecate`, `probe list|review`,
`conflict list|show|resolve`, `export`, `verify`, `stats`, `vuln build` (advisories from NVD files you downloaded, with CISA KEV; refuses without `--include-unreviewed`; `owfscan scan|batch run --vulns` reads it), `lifecycle build` (support dates beside the registry; own schema `lifecycle`; refuses without `--include-unreviewed`; `owfscan scan|batch run|stats --lifecycle` read it: status of the release line of each detected version). `scan|batch run --list category=format:path` marks third-party domains with the user's lists. `scan|batch run --extract SELECTOR` reads CSS-selected text of every page; every page also has `facts` (title, h1, lang, ...): the site's text, untrusted, never in `stats`. Every page also has `hygiene` (counts of images, scripts, forms; facts) and the result has `identifiers` (analytics and tag IDs; `stats` counts kinds, never values) and `freshness`. Opt-in, also on `batch run`: `--site-files`, `--delivery`, `--legal` (VAT numbers: personal data in some cases, off by default), `--asn FILE` (user's database; none shipped). `scan --depth` also gives a `crawl` report (coverage by section, problems, review of the pages read; `--from-sitemap`, `--languages`; slows down on 429/503, stops after three 403/429; `batch run` still reads home pages only) and `technologies[].pages`; with `--cache-dir` stale pages are revalidated (304). `owfscan sbom|export` (CycloneDX, CSV, SARIF from a result; `batch export` also JSONL; filters `--tech --category --kev --min-cvss ...`, `--fields`, `--sort`: orderings, not a measure of security), `scan --screenshot FILE` (with `--browser`; `--browser-pages N` opens more pages of a crawl; `batch run --browser` too), `--jarm`, `owfscan mcp`. `owfscan diff a.json b.json` (what changed between two results), `owfscan cluster` (sites of a batch linked by shared identifiers or certificate organization: site-level, never in `stats`;
 a fixed, documented list of placeholder values never links and is listed) and `owfscan batch rules` (how many sites each rule matched: where to look, never a change of health). `owfscan site build --bot bot.db -o public [--sites]` (static site; per-site pages are opt-in: site-level data, not to publish from an unreviewed export), `owfscan stats` (aggregates of a batch, schema `stats`, no site-level data). `owfscan batch run|status` (list of sites, home only, SQLite, resumable; `internal/scan/batch`). `owfscan report` (HTML, `internal/scan/report`: no script, escaped, deterministic). `owfscan` reads limits from `~/.config/owf/owfscan.toml` (`owfscan config init|show|path`; `internal/scan/config` is the one place for defaults; the file never enables contacts or lifts guards). `owfscan`:
`scan`, `extract`, `links`, `social`, `observe`. `owfscan bot seed|run|status|exclude|filter` (the crawler: own `bot.db`, home pages only, `docs/bot.md`; block lists are the user's choice and none is shipped; `bot run` refuses to start without one unless `--no-filter`; robots.txt is never ignored; no probes; contacts are dropped before saving; the file cannot enable any of that). `refresh` fetches one commit
with `git` (sparse, pinned by SHA) and imports it; `--dry-run` first.

## Working conventions

- Run `make check` (gofmt, license headers, vet, golangci-lint, tests with
  `-race`) before finishing. `make validate-corpus` needs git and network.
- New files need the SPDX header: `git add` them, then `make addlicense`
  (it only sees tracked files). Lefthook hooks run via `make hooks`.
- Tests use fixtures copied unmodified from pinned revisions; opt-in tests on a
  full clone use `OWF_*_SNAPSHOT` (see `docs/`). Memory and SQLite must pass the
  same contract tests. Changes to the public model update the schema and its
  tests.
- Keep changes small and tested. Prefer explicit SQL and plain interfaces; no
  ORM, no Go plugins. Handle context cancellation and errors explicitly; do not
  log secrets.
- Measure before deciding (real data, not guesses), report numbers honestly, and
  record limits and unresolved choices in `docs/`.

## State and next steps

The maintainer keeps the current to-do list, local state and working preferences in `TODO.md`
(local, not versioned; read it first if it exists).

Done: model and schema, ten importers (cdncheck and the project's own `curated` included), pinned fetch, reconciliation and merges,
vendors from CPE, offline matcher and validation harness (case files and
upstream examples, with the origin of each piece of evidence), redistribution
guard, the lifecycle dataset, and in the scanner: lifecycle and patch lag, third parties, page facts,
hygiene, identifiers, site files, delivery checks, ASN lookup, crawl report, diff, cluster, rule-use report.

Open, roughly in order:
0. Scanner `owfscan` (docs/scan.md): links, domains, social profiles and contacts
   `owfscan scan` works (fetch, observe, engine, links, social, contacts, `--depth`, friend domains, `--browser`,
   `excludes`/`requires`, `--active` with `owf probe review`). Next: browser on more pages, a reviewed list of related domains,
   reading script files for version banners (not done: it costs requests, measure first), a first run of the batch tools
   (`batch rules`, `cluster`) on real data.
1. More cases: 115 Enthec rules and 2 nuclei groups have test evidence (Recog has
   685 from upstream examples). Next: the remaining popular technologies, nuclei
   groups, and cookie rules whose names look like patterns.
2. Legal review of every source.
3. Releases: semantic versioning of the data, a published schema URL, release
   notes (always explicit, never automatic); export of conflicts and aliases if
   a consumer needs them.
4. Separate repositories for the detection engine and the public site.

The crawler (`docs/bot.md`) is built and tested with local servers, **not yet run on real sites**; `scan/client.Options.Transport` exists for it (whoever sets it owns the address guard).

Docs: `docs/domain-model.md`, `lifecycle.md`, `sources.md`, `dedup-design.md`, `validation.md`,
`redistribution.md`, `scan.md` (scanner design and decisions), `owfscan.md`
(scanner user guide), `bot.md` (the crawler).
