# Upstream sources: analysis

Snapshot taken on 2026-11-17 from shallow clones of each default branch.
This is a technical survey, **not legal advice**. Every license conclusion
below needs a legal review before any data is redistributed (see AGENTS.md).

| ID (proposed) | Upstream | Revision | Repo license | Data type | Priority |
|---|---|---|---|---|---|
| `enthec-webappanalyzer` | github.com/enthec/webappanalyzer | `9e52f10` (2026-11-15) | GPL-3.0 | JSON, Wappalyzer format | **1** |
| `httparchive-wappalyzer` | github.com/HTTPArchive/wappalyzer | `35b0847` (2026-11-17) | GPL-3.0 | JSON, Wappalyzer format | 2 |
| `whatweb` | github.com/urbanadventurer/WhatWeb | `d279d93` (v0.6.4, 2026-04) | GPL-2.0 (see below) | Ruby DSL plugins | 3 |
| `wappalyzergo` | github.com/projectdiscovery/wappalyzergo | `a702881` | MIT (code) | Derived JSON, Go | reference only |
| `opentechalyzer` | github.com/Houseofmvps/opentechalyzer | `a3d30e4` | MIT | TypeScript objects | reference only |
| `cern-wad` | github.com/CERN-CERT/WAD | not cloned | GPL-3.0 | n/a | skipped |

## Enthec WebAppAnalyzer (first importer candidate)

- A community continuation of Wappalyzer, which went closed source in
  August 2023. Enthec states it keeps the same JSON structure.
- Layout: `src/technologies/{_,a..z}.json` (one object per technology, keyed
  by name), `src/categories.json`, `src/groups.json`, and a `schema.json`
  for validation. `icon` references images in the upstream repo.
- **7704 technologies.** Field usage (count of technologies):
  `cats` 7704, `website` 7704, `description` 7226, `saas` 5023,
  `pricing` 4518, `scriptSrc` 3913, `js` 3366, `dom` 1644, `implies` 1025,
  `oss` 852, `scripts` 814, `meta` 765, `requires` 700, `headers` 674,
  `cpe` 466, `cookies` 379, `html` 359, `xhr` 147, `dns` 145,
  `requiresCategory` 90, `url` 86, `text` 61, `excludes` 47, `css` 22,
  `certIssuer` 6, `probe` 3, `robots` 1.
- Categories are numeric IDs (`cats: [1, 25]`) resolved through
  `categories.json`, which also has `groups` and `priority`.
- Pattern strings carry inline modifiers after `\;`, e.g.
  `"^(.+)$\\;version:\\1"` and `\\;confidence:50`. The extractor must parse
  these and keep the raw string.
- The format already supports DNS records, DOM queries, cookies, headers,
  meta tags, script URLs, JS globals, XHR, `implies`/`requires`/`excludes`,
  CPE (a vendor/product hint) and `probe` (active). It covers most
  observation types in AGENTS.md. TLS is only partly covered (`certIssuer`).
- There is **no** per-rule ID, revision, license, or test evidence. The
  technology name is the only upstream identifier, and it can change.
  Provenance must be stored as (source, revision, file, technology name).
- Active probes (`probe`, `robots`) are very rare. Import them as
  `status=draft` and review them against the project's active-probe policy.

### Licensing concerns
- The repo is GPL-3.0, which fits this project's GPLv3+ preference.
- The data descends from the older Wappalyzer project, which was MIT-licensed
  before the 2023 closure, plus later contributions. Lineage and any
  per-file notices must be checked. The GPL-3.0 on the repo may not map
  one-to-one onto every record.
- Icons are third-party logos and trademarks. **Do not import icons**. Keep
  only the icon file name as raw data.

## HTTP Archive Wappalyzer

- A fork of the last open-source Wappalyzer. It powers the monthly HTTP
  Archive crawl. The README says the Wappalyzer site and extension are not
  part of it.
- Same layout and schema as Enthec, with 4009 technologies against Enthec's
  7704. 3992 names overlap, 3712 are only in Enthec, and 17 are only in HTTP
  Archive. Of the overlapping names, 3311 have different definitions, so the
  two sets have diverged.
- A good second source for testing deduplication and conflict handling,
  because it has the same format and different content. It may also share
  provenance with Enthec for the older records.
- It is not independent evidence, since both derive from the same ancestor.
  Per AGENTS.md, do not raise confidence when both agree.

## WhatWeb

- Ruby plugins: 1835 files in `plugins/`, each a `Plugin.define do … end`
  DSL block with `name`, `authors`, `version`, `description`, `website`,
  `dorks`, `matches`, and `passive`/`aggressive` blocks.
- `matches` entries use `:text`, `:regexp`, `:version`, `:url` (an extra
  request), `:md5` (favicon or file hash), `:tagpattern`, `:certainty` and
  `:name`. Passive blocks hold arbitrary Ruby code.
- Roughly 282 plugins use `:url` or `:md5`, and 24 use `aggressive` blocks.
  These are active probes and need explicit review.
- **Parsing is hard.** A static extractor can handle the declarative
  `matches` and `dorks`. The Ruby logic in `passive`/`aggressive` blocks
  cannot be converted faithfully. The extractor should import the
  declarative part, record a warning for the code, and keep the plugin
  file reference.
- Licensing: the LICENSE file is GPL-2.0. Source headers say "version 2 of
  the License, or (at your option) any later version", which is
  GPL-2.0-or-later and would be compatible with GPL-3.0-or-later.
  However, each plugin header says it "may be subject to redistribution
  and commercial restrictions", so **per-plugin terms need checking**.
  This is the biggest licensing risk of the sources surveyed.
- Plugin authorship lists are useful provenance. Preserve them.

## wappalyzergo and opentechalyzer (references only)

- `wappalyzergo` (MIT) consumes Enthec and HTTP Archive data. Its
  `fingerprints_data.json` is a normalized derivative of upstream data,
  not an independent source. Use it as a **reference matching engine**
  (regex normalization, performance) for the future detection engine. Do
  not import its data.
- `opentechalyzer` was a reference here; it is now **imported** (section
  below). Its README notes that mixing GPL data would change the licence
  of the combined work, which does not apply to the files imported.
- `CERN-CERT/WAD` (last push 2023-09) is skipped because it is unmaintained.

## Consequences for the domain model

1. A rule needs an observation type, operator (regex, substring, exists,
   equals), pattern, optional version extraction, and confidence. Enthec's
   `\;version:` and `\;confidence:` modifiers map to those fields.
2. Wappalyzer groups several observations under one technology with
   implicit OR semantics. The model needs one fingerprint per observation,
   with an explicit grouping, so provenance and validation are tracked
   per rule.
3. Categories are numeric upstream IDs and must map to canonical category
   IDs. The upstream ID is stored as provenance.
4. `implies`, `requires`, `excludes` become `Relationship` entries.
5. `cpe` should populate Vendor/Product data and a version-matching hint.
6. Upstream has no stable rule IDs. Canonical IDs must be generated and
   mapped to (source, name, rule hash).
7. Active probes (WhatWeb `:url`/`:md5`, Enthec `probe`) are a separate
   kind with an explicit safety policy.
8. Raw source records must be preserved. Pattern modifiers and DSL
   details will need re-normalizing later.

## Status in the catalogue

Both Enthec and HTTP Archive are in the built-in catalogue and share the
`wappalyzer` extractor (`internal/extractor/wappalyzer`). `owf source refresh
<slug>` fetches either. Both are `redistributable: unreviewed`.

## Recommended import order

1. Enthec: the largest source, a simple JSON format, a GPL-3.0 repo, and a
   JSON Schema from upstream we can reuse for validation.
2. HTTP Archive: the same extractor with a different source config. It
   tests deduplication and conflicts.
3. WhatWeb: a different format, after the licensing review. It proves the
   abstraction is source-independent.

## Open questions

- Legal review of data lineage (Wappalyzer MIT → GPL) and of WhatWeb's
  per-plugin redistribution terms.
- **Decided:** published data uses the same license as the code
  (GPL-3.0-or-later). Sources with incompatible or unclear terms are not
  redistributed until reviewed. WhatWeb is the main open case.
- Pin snapshots by commit SHA and store a checksum of each imported file.

## Value of the sources (measured 2026-11-17)

**HTTP Archive adds almost nothing to Enthec.** It is a fork of the same
ancestor. Compared by technology (slugified name) and by rule (technology,
observation, normalized target, operator, pattern, version extract):

| | Enthec `9e52f10` | HTTP Archive `35b0847` |
|---|---|---|
| Technologies | 7696 | 4009 (13 not in Enthec) |
| Distinct rules | 15830 | 8918 (8680 identical to Enthec) |
| Rules only here | | 238 (212 on technologies Enthec has, 26 on the 13 new ones) |

Combined, HTTP Archive adds 1.5% of the rules. Its use is as a drift check and
as a test of the reconciliation machinery, not as coverage. Agreement between
the two is not independent evidence.

**Candidate sources with different data** (all surveyed through the GitHub
API; repository licenses are not proof of the license of the data, and some of
these derive from Wappalyzer data, which would carry its lineage):

| Source | Repo license | Active | What it holds |
|---|---|---|---|
| projectdiscovery/nuclei-templates (`http/technologies`) | MIT | yes | 766 per-product detection templates plus ~400 in subfolders, mostly self-hosted and enterprise products; a name match finds only 120 of the 766 in Enthec, so up to ~650 may be new. `tech-detect.yaml` is itself Wappalyzer-derived. Templates use matchers (words, regex, status, favicon) and extractors for versions. |
| same repo, `http/exposed-panels` | MIT | yes | 1589 login/admin panel detections, ~1489 with no name match. Path probes: they would become `draft` probes with `safety_review: pending`. |
| rapid7/recog | BSD-2-Clause (Debian copyright file) | yes | Banner and header fingerprints with product, vendor, version and CPE: 458 `Server` headers, 548 favicons, 460 HTML titles, 86 cookies, 80 `WWW-Authenticate`. Different data from Wappalyzer, and it carries CPE vendor/product. |
| RetireJS/retire.js | Apache-2.0 | yes | 77 JavaScript libraries with version extractors (uri, filename, file content, hashes). Small; also holds vulnerability data, out of scope. |
| EnableSecurity/wafw00f | BSD-3-Clause | slowly | 173 WAF plugins written as Python code, hard to import faithfully. |
| 0x727/FingerprintHub | MIT | yes | Nuclei-style web fingerprints; lineage unclear (may reuse other projects' rules). |
| EdgeSecurityTeam/EHole | Apache-2.0 | stale (2024-04) | Fingerprints focused on Chinese systems. |
| urbanadventurer/WhatWeb | GPL-2.0 | yes | 1835 Ruby plugins; each plugin header says it may carry redistribution restrictions. Not before a license review. |
| CMSeeK | GPL-3.0 | yes | CMS detection inside Python code. |

Out of scope by AGENTS.md: the CVE, vulnerability, misconfiguration and
default-login templates of nuclei-templates. They are exploit or
authentication checks, not fingerprints.

These overlap figures are rough: they match names, not rules. Real rule
overlap is known only after an extractor exists.

## Recog (imported, `rapid7-recog`)

Extractor: `internal/extractor/recog`. Snapshot `f1191e2`, 3.6 MB, refresh in
about 2 s. Only the web databases are read: `http_servers`, `http_cookies`,
`http_xpoweredby`, `http_wwwauth`, `http_header.x-fortisandbox-version`,
`html_title` and `favicons`. The other 45 databases (SSH, SMTP, SNMP, DHCP,
x509, JARM, ...) are not web data and are out of scope for now. (The scanner has its own JARM
fingerprint of a host, `--jarm`, which is not a registry rule; see `docs/owfscan.md`.)

| | |
|---|---|
| Fingerprints in the 7 databases | 1630 |
| Imported as rules | 1176 (317 with a version) |
| Skipped, counted in warnings | 454: 448 identify only an OS or hardware, 6 take the product from a capture group |
| Technologies | 794 (758 product names; names shared by several vendors are shown as `<vendor> <product>`) |
| Rules by kind | favicon MD5 460, header 411, page title 226, Set-Cookie line 79 |
| Vendors | 190, of which 65 already existed from Enthec's CPEs |
| Identity candidates with Enthec | 74, all with unknown websites: about 9% of Recog's technologies match an Enthec name, so about 720 are new |
| Patterns RE2 cannot run | 0 |

What is different from the Wappalyzer-format sources:

- **New kinds of observation.** Enthec has no favicon, page title or raw
  `Set-Cookie` rules. Recog's 686 of them are new data. (Favicon rules carry
  the algorithm in the target, `md5`.)
- **Source confidence.** Recog states a preference per database (0.85 to
  0.90) and, sometimes, a per-fingerprint certainty. Both are kept as the
  rule's original confidence.
- **Case sensitivity.** Recog patterns are case-sensitive unless flagged
  `REG_ICASE`; the registry matches case-insensitively by default, so
  case-sensitive patterns get an explicit `(?-i)` prefix. Patterns RE2 cannot
  run would be marked `pcre` (new `regex_flavor`); none of these do.
- **Product names are not identities.** `Dashboard`, `HTTP`, `Media Server`,
  `CMS` and `Horizon` are products of several vendors. A technology is a
  (vendor, product) pair. This was found by importing real data: keying by
  product name alone merged unrelated products.
- **Upstream ships its own tests.** Every fingerprint has `<example>` strings
  (1662 on the imported rules), often with the expected version. They are kept
  in each rule's raw fragment. As a conformance check, all 1662 pass with the
  registry's matcher, including version extraction and case sensitivity.
  That confirms the mapping. `owf fingerprint test --upstream-examples
  --apply` also uses them as test evidence, with negatives from other products'
  banners (see validation.md): 685 of the 1176 rules reach `ok`, marked as resting
  on upstream examples only.

Licensing: `debian/copyright` says BSD-2-Clause, Copyright 2014 Rapid7, Inc.
The GitHub API reports no license for the repository. The data has many
contributors. The source stays `unreviewed` until someone reviews it; the BSD
notice must be kept when redistributing.

Not done: the vendor name of a Recog product without a CPE is not used (vendors
are keyed by CPE identifier), and the operating-system and hardware entries
(448) are skipped rather than modelled.

## Nuclei technology templates (imported, `projectdiscovery-nuclei-templates`)

Extractor: `internal/extractor/nuclei`. Snapshot `91be390`, `http/technologies`
only (27 MB with git data, about 4 s). The repository is MIT, Copyright 2025
ProjectDiscovery, Inc. Out of scope by AGENTS.md: CVE, vulnerability,
misconfiguration and default-login templates, which are exploit or
authentication checks.

A template is a request plus matchers combined with `and`/`or`. The extractor
turns that formula into an OR of clauses; a clause with several terms becomes a
**group** of rules that must all hold (`group_id`), which is what the model had
been reserving it for. Real data:

| | |
|---|---|
| Templates in `http/technologies` | 1164 |
| Templates that produced at least one rule | 779 (67%); 5 generated ones are not read as products |
| Technologies | 1421 (775 from the favicon table, the rest from per-product templates) |
| Rules | 4994 stored (5151 extracted; equivalent rules merged) |
| Groups | 1627 groups, 3866 grouped rules |
| Probe rules | 2172, on 304 distinct paths, all `GET`; each is a draft with a pending safety review |
| Favicon hashes | 765 mmh3 (new: Recog's 460 are md5) |
| Vendors | 128, of which 63 were already known from CPEs |
| Identity candidates with Enthec and Recog | 207, so about 85% of the technologies have no name match |

**Skipped, counted in warnings:** payload lists (241 templates, wordlist-driven
probes), `dsl` outside the supported subset (58 blocks), `POST` (23), raw
requests (22), request headers or bodies (7), flows (8), negative matchers (3),
paths with variables (8), and a favicon hash on a probed path (53). A clause is
all or nothing: if one term cannot be represented the whole clause is dropped,
because keeping the rest would make the rule match more than the template does.

**Generated templates are not read as products:** `tech-detect` is generated
from Wappalyzer data (it duplicates the Wappalyzer-format sources and has its
lineage), `fingerprinthub-web-fingerprints` from FingerprintHub data, and the
WordPress plugin and theme lists and `waf-detect` are lists of thousands of
entries. `favicon-detect` is read as a table of favicon hashes (the status
condition is dropped, because a matching hash already implies a favicon was
served).

**Version extractors.** Nuclei reads versions with extractors, which are not
matchers: they never decide that a product is there. A regex extractor with a
capture group becomes a rule with `role: version` (a regex plus a
`version_extract`), on the same request as the detection rules of its template
(a probed path stays a probe). It applies only when a detection rule of the same
technology matched; `matcher.Version` reads it. Real data: 209 templates have
extractors, 110 technologies get at least one version rule (150 rules stored, 62
of them on probed paths). An extractor is taken for a version if it is named
`version`, `detected_version`, `internal_detected_version` or has "version" in
its name, or if it is unnamed and its pattern looks numeric. Skipped and counted:
`kval`, `json`, `dsl` and `xpath` extractors (61), regex extractors that read
something else (a domain, an id, a timestamp: 136), regex extractors without a
capture group (147; whole-match extractors return a banner, not a version), and
groups that do not exist. The unnamed-pattern check is a heuristic and errs on
the side of dropping. Templates whose matchers are outside the subset
(`compare_versions` in the end-of-life templates) give no version either. Redirect
settings of the requests (`host-redirects`, `max-redirects`) are ignored, and
`{{RootURL}}` is treated like `{{BaseURL}}`.

**Safety.** Probes are only imported, never run by this project. Review them
before approving: `owf fingerprint list --observation probe_response`, and
`owf fingerprint lint` flags the 83 whose path has a query string. Several
paths are error-page triggers or configuration files; a reviewer decides whether
a probe is harmless before its `safety_review` becomes `approved`.

**Licensing.** The repository license is MIT. Templates have many authors, and
some derive from other projects; the generated ones that say so are skipped, but
nothing proves that the others are free of such lineage. The source stays
`unreviewed`.

## OpenTechalyzer (imported, `houseofmvps-opentechalyzer`)

MIT. The fingerprints are TypeScript object literals in `src/fingerprints/*.ts`
(9 data files; `index.ts` and `external.ts` are code and ignored). The extractor
reads them as **data**: a small tokenizer and parser for the subset used (objects,
arrays, strings with `+`, numbers, booleans, null, comments, JavaScript string
escapes). Nothing is executed; a file that uses anything else (a spread, a call, a
template substitution) is skipped whole with an `unparsable_file` warning rather
than half-read. Measured on revision `a3d30e4` (2026-11-20), on a copy of the
registry:

- 586 technologies (two skipped, below), 55 categories, 1305 fingerprints, 143
  relationships (`implies`, `requires`, `excludes`).
- Observations: `script_url` 376, `html` 328, `js_global` 180, `request_host` 143,
  `http_header` 130, `set_cookie` 49, `dns_record` 26, `probe_response` 25,
  `meta_tag` 25, `stylesheet_url` 10, `css_content` 7, `page_url` 4, `robots` 2.
- **Cookies.** The keys are regular expressions over the name (`^PHPSESSID$`), so they
  become `set_cookie` rules over the `name=value` line (`^(?:PHPSESSID)=`), as Recog's do.
- **Case.** The engine matches case-insensitively; a pattern with `caseSensitive` is
  wrapped in `(?-i:...)`, so `G-XXXXXXXX` does not match `g-recaptcha`.
- **Versions.** `$1` becomes `\1`. 34 patterns carry one.
- **Not mapped, counted in warnings and kept in `raw`:** `npmDep` (148, a package name inside
  a bundle; the scanner has no such observation), pattern identifiers `id` (10, for example a
  GTM container: the model has no field for one yet).
- **Out of scope, skipped:** the two technologies whose probes are marked `intrusive`
  ("Exposed Git repository", "Exposed .env file"): they look for exposed files.
- **Probes** (25 rules) are drafts with `safety_review: pending`, as always; the accepted
  status codes stay in `raw` and the matcher reads the body.
- **`request_host`** (143) is evaluated with `--browser`: the browser records the host
  of every request the page makes (documents, scripts, images, fetch, beacons; lower-case,
  including requests the proxy refused). Without a browser the rules are reported as "needs
  a browser". On pirelli.com it added one technology (18 to 19). `css_content` (7) is not
  evaluated yet (needs the stylesheet files): "not supported by the matcher".
- One upstream `website` is not a URL (`https://rebuyengine\\.com`); it is left out
  with an `invalid_website` warning.
- **Overlap** (import on a copy, `owf source refresh`): of 586 technologies, **453** open an
  `identity_candidate` conflict with an existing one (394 with the same website domain, 34
  different, 25 unknown) and about 133 are new; 5 category conflicts. Candidates still
  need a reviewer. On mr70.eu the scan finds the same technologies as before, with
  more rules matching (Netlify 2 to 4, Hugo 1 to 2, Google Tag Manager 1 to 2) and
  "Google Analytics 4" appearing next to "Google Analytics" until merged.


## WhatWeb (imported, `urbanadventurer-whatweb`)

`urbanadventurer/WhatWeb` @ `d279d93042d034f3fd29d5a893d44ccc0595d3f8` (2026-04-03), `plugins/*.rb`.
GPL-2.0 (`LICENSE`); each plugin says it "may be subject to redistribution and commercial
restrictions". The maintainer decided the licence question is settled (`sources-plan.md`);
it is recorded with `owf source review` when the source is imported into the registry.

The extractor (`internal/extractor/whatweb`) reads the `matches [ {...}, ... ]` list of each
plugin as data (a reader for the subset of Ruby used: symbols, strings, `/re/` and `%r{}`
literals, numbers, arrays; no Ruby is run). Measured on the full clone:

- **1832 plugin files, 1685 technologies and 5550 rules imported** (after merging 51 duplicate
  rules): body `html` rules about 4300, `http_header` about 750, `set_cookie` about 210,
  probes about 300.
- **Mapping.** `:text` is a literal (escaped, case-sensitive), `:regexp` and `:version` are
  regular expressions over the body (`:version` also detects; `:offset` chooses the group),
  `:search=>"headers[x]"` is a header rule (`set-cookie` a cookie rule), `:certainty` is
  the confidence. Ruby anchors are line anchors and matching is case-sensitive unless `/i`,
  so each regex is wrapped in `(?m-i:...)`; all of them are RE2 (none needed the `pcre` flavour).
  A rule that matches any value of a header becomes an `exists` rule.
- **Probes.** A clause with `:url` becomes a GET probe: `draft`, `safety_review: pending`, never
  approved by the extractor.
- **Not read, counted in warnings.** 208 plugins also detect with Ruby code (`passive` or
  `aggressive` blocks) and 1 only with code; 389 clauses with `:md5` (hashes of files, mostly
  to read a version) and 10 with `:tagpattern`; 18 clauses that are Ruby expressions or have
  string interpolation (skipped whole); 5 plugins that only print a header (Content-Security-Policy
  and similar) and 28 that had no usable clause.
- **Overlap.** Registry before the import: 9842 technologies; by name only 16% of WhatWeb's
  names existed. The import gave 279 new candidate conflicts and no change to existing records.
  Not checked: how many rules are redundant with other sources' rules, false-positive rate (the
  new rules have `health: unknown`; many are single words), and 17 websites written without a
  scheme or as free text (the plugin's own text is kept in `raw`).

## FingerprintHub (imported, `0x727-fingerprinthub`)

`0x727/FingerprintHub` @ `120898f9001a60e406311b12c8d0d5fbe4321a4e`, directory
`web-fingerprint/` (the database of observer_ward). Licence MIT, read in
`LICENSE.md`. The README adds that the content is for study and security work and
not for profit: not a licence term, to be read when recording `owf source review`.

- **Format.** Nuclei-style templates (3505 files, 999 vendor directories). The
  extractor is the nuclei one with another root (`nuclei.NewFor`), plus the
  `favicon` matcher (a `hash` list of md5 hex or mmh3 decimal values, read as
  `favicon_hash` rules with target `md5` or `mmh3`). The copies kept under
  `00_unknown` are read last, so the vendor's copy wins (91 such duplicates).
- **Extracted** (measured 2026-11-23, import into a copy of `owf.db`): 3411
  technologies, 5501 rules: `html` 4981, `response_headers` 236, `favicon_hash` 284 and
  20 probes (drafts, safety review pending); the extractor emits 5521 and six are merged as duplicates on import.
  Skipped and counted: POST (2), request headers or body (1), a favicon hash on a probed
  path (1), an extractor without a capture group (1). No version rules (almost no
  template has extractors). No template has severity above `info`.
- **Overlap.** The import added 881 candidate conflicts (same-name technologies);
  about 27% of template ids have a technology of the same name already. Many new
  products are Chinese or industrial software absent from the other sources.
- **Lineage.** The nuclei source already skips the template generated from this
  data (`fingerprinthub-web-fingerprints`), so there is no double counting there.
- **Formula from the FOFA query (exception to "the importer never corrects").** Many templates
  list their terms as a word matcher or matchers with nuclei's default OR, while the
  template's own `fofa-query` says they were meant to hold together (`kan`: `title="kan" &&
  body="_next"` matched every Next.js site; `spring_cloud_config`: `label` OR `profiles`).
  `nuclei/fofa.go` reads the query as the formula only when it is unambiguous: plain `&&`
  of `body`/`title`/`header` terms, each standing for exactly one matcher term, every
  template term used. Otherwise the formula is kept as written. The rule's `raw` says
  `formula_from` and what upstream had; the import metadata counts them
  (`formula_from_fofa_query`: 20 of 1011 templates at `8e277bd`). This is the importer
  reading intent written by the source itself, not a reviewer correction. Not solved:
  templates that really are one common word (`webp_server_go`: `webp`; `wegia`;
  `atutor`) and broken ones (`adk-python`: a Shodan query pasted into a title regex).
- **Old reading of a changed rule.** When the formula changes, the rule of the old reading
  is no longer in the fresh import: its provenance becomes `removed_upstream` (it is kept,
  and stays `active`). Until 2026-11-25 the scanner and the export still used it, so `kan`
  matched every Next.js site even after the fix (found in the first 1000-site run:
  `spring_cloud_config` on 86% of sites). Now a rule whose provenance is all
  `removed_upstream` is neither exported nor applied (`domain.AllRemovedUpstream`;
  `export.Build` and `engine.New`); one still present in another source, or made by hand,
  stays. Nothing is deleted from the registry. Not measured: the effect on the new run.
- **Not measured.** How many of the 5501 rules duplicate an existing rule; quality of the
  `word` matchers (many are plain substrings of titles and bodies, so they may be weak).

## WAFW00F (imported, `enablesecurity-wafw00f`)

`EnableSecurity/wafw00f` @ `69fbe3956bba47a172cf87e40e9037535d32a130`, directory
`wafw00f/plugins/` (172 Python files, one per WAF or CDN). Licence BSD-3-Clause,
read in `LICENSE`.

- **Format.** Python, read as data (`internal/extractor/wafw00f`: a reader for the
  subset the plugins use, nothing is executed): functions made of
  `if <calls>: return True|False`, with helper functions (`check_schema_NN`).
  Guards `if not X: return False` become required terms (a group of rules);
  `if X: return True` is an alternative.
- **What is read.** WAFW00F sends a normal request and an *attack* request (a
  malicious payload meant to trigger the WAF). Only `matchHeader` and
  `matchCookie` on the normal response are read, as `http_header` and
  `set_cookie` rules. All 292 `matchContent`, 17 `matchStatus`, 5 `matchReason`
  and 16 calls with `attack=True` look at the attack response and are skipped:
  this project sends no such request, so the scanner cannot apply them.
- **Extracted** (measured 2026-11-23, import into a copy of `owf.db`): 104
  technologies (of 171 plugins; 67 detect only on the attack response) and 181 rules:
  90 header regexes, 38 header-present, 54 cookie regexes.
- **Overlap.** 32 of the 104 names already exist in the registry (candidate
  conflicts); about 70 WAFs and CDNs are new.
- **Caveats.** Header rules work on the home page response, which for many WAFs
  shows the product only when a request is blocked, so they may not fire on a normal
  visit; no test evidence yet. No category is assigned (a WAF category is a decision for
  the reviewer). Names have the "(Vendor)" suffix removed; the vendor is kept in `raw`.

## cdncheck (imported, `projectdiscovery-cdncheck`)

`projectdiscovery/cdncheck` @ `3f0345385f2272ec34a6a75ef306a60161795593`, file
`sources_data.json` (2.5 MB). Licence MIT, read in `LICENSE.md`. The file is generated by
ProjectDiscovery from provider-published lists, ASNs and static ranges
(`cmd/generate-index/provider.yaml`).

- **Format.** JSON with four groups. `cdn`, `waf` and `cloud` map a provider to IP ranges
  (about 125000 entries in total). `common` maps a provider to the domains its CNAME
  targets live under (34 keys, 106 unique domains).
- **What is read.** Only `common`: each domain becomes a `dns_record` rule on `CNAME`,
  `(?:^|\.)<domain>\.?$`. The IP ranges are counted and skipped (`ip_ranges_not_read`):
  the scanner has no IP observation, and AWS or Azure ranges change daily.
- **Extracted** (measured 2026-11-30, import into a copy of `owf.db`): 32 technologies and
  102 rules. 23 conflicts for the reviewer: 21 identity candidates (17 technologies already exist
  under the same name; NSFocus matches 5 records) and 2 categories (`cdn`, `security`).
- **Skipped on purpose.** A domain the file gives to two providers is skipped for both
  (3: `edgesuite.net` is listed under Akamai and EdgeCast, `360wzws.com` and `qaxwzws.com` under
  Qianxin and Legendsec). A domain whose parent is also in the same provider's list is
  dropped (the parent's rule matches it).
- **Names are ours.** The file has keys (`qihoo-360-cdn`), not names. The table in
  `cdncheck.go` gives each key a name equal to the one other sources use, folds the three
  keys of the 360 CDN into one technology, and gives CDN and security categories. A key
  that is not in the table is imported under its key and reported (`unnamed_provider`).
- **Caveats.** `amazon` has `cloudfront.net` and `amazonaws.com` under one key, so both
  report "Amazon Web Services" (a CloudFront target is also a CloudFront one: Amazon CloudFront
  exists as a separate technology with its own rule). A CNAME is seen only on the scanned host
  itself, not on the hosts of its resources. No test evidence yet.
- **Fixture.** An excerpt: `common` in full, two ranges per provider in the other groups
  (`testdata/README.md`).

## Curated rules (written by the project, `owf-curated`)

Rules for technologies the imported sources lack. They live in `curated/*.yaml`, are read by
`internal/extractor/curated`, and are imported like any source:
`owf import owf-curated --snapshot . --revision $(git rev-parse HEAD)` (or `owf source refresh`
from a pushed commit). Provenance is the file, the commit and the licence (GPL-3.0-or-later).

- **Format.** `technologies[]` with `key`, `name`, `categories` (names), optional `website`,
  `description`, `saas`, `cpe`; each has `rules[]` with `id`, `observation`, `target`, `operator`,
  `pattern`, optional `group`, `version_extract`, and two required fields: `basis` (where the rule
  comes from, honestly: a page that was read, or "vendor-published names, not checked on a live
  site") and, for a regex rule, `match` and `nomatch` examples.
- **The extractor is strict.** An unknown field, a regex RE2 cannot compile, a missing basis, a
  regex rule without a positive and a negative example, or an example that does not behave as
  written is an error. The examples are not test evidence for `health`: they are the author's own
  samples. `health` stays `unknown` until a case runs through `owf fingerprint test`.
- **No confidence** is set: the registry's default applies.
- **Before adding a rule, look at the registry by pattern, not only by name.** A first list of
  "missing" technologies (2026-12-27) was mostly names under another spelling (Google Font API,
  Mouse Flow, theTradeDesk, an Azure DNS rule inside Azure). Search patterns (`azure-dns`,
  `mouseflow`) in `registry.json` first.
- **First batch (2026-12-27):** Bing Maps, Akamai Edge DNS, UltraDNS, Namecheap DNS, Mimecast,
  SurveyMonkey: 6 technologies, 9 rules, 5 category candidates for the reviewer (the same
  situation as cdncheck). Only Bing Maps was checked against a vendor page; the others use the
  names the vendors publish and are marked so in `basis`. Not done: Brotli (the scanner's HTTP
  client decodes the response and may not keep `Content-Encoding`; the delivery check is the
  place for it) and Schema.org (a page feature, not a product).
- **Second batch (2026-12-27):** third-party domains that sites requested (stats of the 2000-site
  run and of a 100-site browser run) and that no rule of the registry mentions: Adobe AEM RUM
  (`rum.hlx.page`, from the helix-rum-js README), Vidyard, and new rules for LivePerson
  (`lpsnmedia.net`), ExoClick (`magsrv.com`), ADFOX (`yastatic.net/pcode/adfox`) and OneTrust
  (`geolocation.onetrust.com`). The last four exist already under the same name and website, so the
  import opens a `same_domain` identity conflict for each: merging them is the reviewer's decision.
  Most are from memory and `basis` says so.
- **Imported into `owf.db` (2026-12-27, revision `f9595bf`).** The 14 conflicts the import opened
  were merged with a note: 10 category copies into the existing categories, and the four products
  above into their existing records, which now also have `owf-curated` provenance. Merging is what
  a reviewer is expected to do for a curated rule written for an existing product.
- **Not run on real sites.** Live scans are only on sites the maintainer names.
