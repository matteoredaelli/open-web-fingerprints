# Known vulnerabilities: design and state

State of 2026-12-01. Decided by the maintainer: CVSS shown as the source's own field, KEV flag included,
feeds from local files only. `AGENTS.md` was changed accordingly (exploit code and test templates stay out of scope).

**Built:** `internal/vuln` (NVD API 2.0 reader, KEV, version comparison, matching), schema `vulnerabilities`,
`owf vuln build`, `owfscan scan|batch run --vulns`, result fields `technologies[].advisories` and `advisory_source`.
`export`/`batch export` filters and columns (KEV, CVSS) and the CycloneDX `vulnerabilities` of `owfscan sbom` are built.
`stats` (block `advisories`, text and HTML), the HTML report (badges, "Worth a look") and `mcp --vulns` are built too.
**Not built:** diff of advisories between two scans. **Not measured on real feeds** (no NVD files were downloaded in this session; tests use small fixtures).

## Goal

For a technology the scanner detected **with a version**, say which published advisories
list that version as affected, from a file the user supplies. Same shape as `--lifecycle`
and `--asn`: a lookup in the user's data, no network, nothing shipped by the project.

## What changes in the rules, and what does not

Allowed by this proposal:
- a separate dataset (`vulnerabilities.json`, own schema) built from advisory feeds the user downloads;
- `owfscan scan|batch run|stats --vulns FILE` matching detected CPE + version against it;
- the result carries advisory identifiers and the upstream facts about them.

Still out of scope:
- exploit code, nuclei CVE or misconfiguration templates, default-login checks;
- any request whose purpose is to trigger or confirm a vulnerability (the scanner stays GET-only and passive);
- a risk grade or a single number for a site. Since 2026-12-01 `AGENTS.md` allows a priority *index* or ordering
  (by KEV, the feed's CVSS, end of life) with a fixed documented formula, visible components and named sources; none is built yet. Upstream values (CVSS vector and base score, KEV listing)
  are shown only as the source's own fields, with the source named, never summed or ranked by us.

## What the result may say

"CVE-2023-XXXX lists `nginx 1.18.0` as affected, according to NVD (feed of DATE)."
It must never say "this site is vulnerable". Reasons, to be repeated in the docs and the result's notice:
- the version comes from a rule that can be wrong (see `docs/owfscan.md`, "In the statistics");
- distributions backport fixes without changing the version string;
- a banner may be hidden or edited;
- a configuration or module may make an advisory not apply.

Without a detected version there is **no match**: the scanner does not list every advisory of the product.

## Data sources to consider (licences not yet verified: do it before choosing)

| Feed | Matches by | Note |
|---|---|---|
| NVD (CVE API 2.0 / JSON feeds) | CPE 2.3 with version ranges (`versionStartIncluding`, `versionEndExcluding`, ...) | Fits the registry's CPE directly. Large; filter to the registry's vendor:product pairs at build time. |
| CISA KEV | CVE ID | Small list of exploited-in-the-wild CVEs. Flag only (`known_exploited: true`), no extra judgement. |
| OSV | package ecosystem and name | Mostly language packages, not CPE: a poor fit for web servers and CMSs; maybe for JS libraries (npm) later. |
| EPSS | CVE ID | A probability score from a third party. Left out of the first version (it is a score). |

NVD is the first choice because the registry already stores CPE (`cpe` per technology, `vendors from CPE`).

## Design

1. **Dataset apart from the registry**, like lifecycle: a technology's advisories are not
   observation rules, and the registry's source-ownership rule would not hold. Package
   `internal/vuln`, schema `schemas/vulnerabilities.schema.json` (draft 0.1.0).
2. **`owf vuln build --registry registry.json --nvd DIR [--kev FILE] -o vulnerabilities.json`**:
   reads the user's local feed files (no download in the first version; the user chooses the
   source and the date), keeps only entries whose CPE `vendor:product` is one of the registry's,
   writes for each: ID, source, the affected ranges, fixed-in version when the feed gives one,
   upstream severity fields as given, KEV flag, feed date and the file's hash.
   Refuses without `--include-unreviewed` while the feed's redistribution is unreviewed, like `lifecycle build`.
3. **Matching** (`Document.Match(technologyID, version)`): compare the version to each range.
   Version ordering is the hard part: semantic versions are easy, `1.2.3b`, `2.4.x`, dates and
   distribution suffixes are not. A version that cannot be compared is reported as
   "not comparable", never as a match and never as safe.
4. **Result**: `technologies[].advisories`: list of `{id, source, fixed_in?, known_exploited?, severity?: {source, vector, base_score}}`
   plus a result-level notice (the sentence above) and the feed's date. Public type goes in `scan/result.go`,
   so the result schema and its tests change.
5. **Statistics**: counts only (technologies with a listed advisory, by advisory count band). No site-level
   data in `stats`, as for every other block.
6. **Report and SBOM**: the CycloneDX view can carry them as `vulnerabilities` of a component; this
   is where consumers (Dependency-Track and similar) expect them. The HTML report shows them with the notice.

## Checks before building

- Read the licence terms of the NVD feeds and of KEV; record the decision with `owf source review`-style notes.
- Measure on real data: how many registry CPE vendor:product pairs exist in NVD, and how many of the 79
  technologies with a version rule have comparable versions.
- Compare the matches of 20 known sites by hand against NVD's own CPE search. Report precision, not only counts.

## Rule changes to apply if approved

- `AGENTS.md`: replace "Out of scope: CVE, vulnerability, misconfiguration and default-login templates"
  with the narrower list above; add `internal/vuln` to the layout; mention `--vulns`.
- `docs/scan.md` ("no CVE checks"), `docs/sources-plan.md` and `docs/sources.md` (Retire.js `vulnerabilities`
  stays unread in the first version), `docs/owfscan.md` (the line saying CVE is out of scope).

## Decisions

1. CVSS: shown, as `{source, type, version, vector, base_score, rating}` of every assessment the feed carries. None chosen.
2. KEV: `known_exploited` flag.
3. Feeds: local files only. A download command may come later.
4. Retire.js data for JavaScript libraries: a second input later, not started.

## Limits to remember

- Matching uses the CPE `vendor:product` of the registry. A technology without a CPE gets nothing (about 830 of 13,800 have one).
- Versions are compared only when they are plain dotted numbers. `1.0.2k`, `2.0-beta` and dates are not judged.
- A range whose bound starts with a letter (`r22`, `x14.3.3`: NGINX Plus, Cisco trains) holds no plain version and is skipped.
- A detected version shorter than a bound of the range ("8.2" against "fixed in 8.2.5") is counted as `unclear`, not listed.
- NVD configurations with AND of components are marked `conditional`; the platform part is not evaluated.
- CPE `update` and `edition` fields are ignored.
- The licences of NVD and KEV are written as "not reviewed" until the maintainer records a decision.
