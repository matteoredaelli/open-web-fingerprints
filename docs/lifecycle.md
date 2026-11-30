# Lifecycle: support dates of versions

State of 2026-11-30. `owf lifecycle build` links the release lines of
[endoflife.date](https://github.com/endoflife-date/endoflife.date) (MIT) to the technologies
of a registry export and writes `lifecycle.json`. `owfscan scan --lifecycle` reads it (`docs/owfscan.md`).

## What it is, and what it is not

For a technology the registry can already read a version from (79 of them, measured below),
the file says which release line a version belongs to and when that line stops being
supported: "PHP 8.2 is in security-only support since 2024-12-31 and ends on 2026-12-31".
It is **not** about vulnerabilities: no CVE, no advisory, no verdict on an installation.
A date is when the maintainers stop supporting a line, nothing else. A backport by a
distribution (a Debian PHP 7.4 that still gets fixes) is not in the data.

## Why a dataset of its own

The registry stores observation rules, and a rule's source owns its content (`AGENTS.md`).
A lifecycle is attached to a technology that another source created, so storing it in the
registry would break that rule, add a record kind to about 25 files (merge, repositories,
export, schema) and import 490 products, 297 of which are not web technologies (Istio,
Gradle, NumPy). A separate file keeps the registry about fingerprints, has its own schema
(`schemas/lifecycle.schema.json`, draft 0.1.0) and keeps the provenance of the dates.
If a consumer later needs lifecycle inside the registry export, the reader and the linker
here are what an extractor would reuse.

## Use

```
owf export --include-unreviewed -o registry.json
owf lifecycle build --registry registry.json --include-unreviewed --map lifecycle-map.json -o lifecycle.json
```

- Downloads one commit of endoflife.date (`products/` only; `--revision` pins it, `--snapshot DIR`
  reads a local copy and needs `--revision` to say which commit it is).
- The source is `unreviewed` for redistribution like every other: `build` refuses without
  `--include-unreviewed`, and the file says `redistributable: unreviewed` and carries a notice.
  Recording a decision for this source is the maintainer's (`docs/redistribution.md`).
- `registry.content_sha256` in the file is the hash of the export it was linked to.

## How a product is linked

1. A decision in `--map` (`{"product": "technology-slug"}`, or `""` to never link). A slug that
   is not in the registry is an error. Decisions are yours and survive refreshes.
2. The CPE (vendor and product) the product declares equals the technology's. A technology
   CPE with a target software (a plugin *for* WordPress) does not count.
3. The product's name or file name equals a name, slug or alias of the technology (case and
   punctuation ignored).

A step that gives exactly **one** technology ends the search. With several candidates the
product is reported as ambiguous and left out; it never picks. A technology is linked to one
product only (`varnish` and `vinyl-cache` both fit `varnish`: the first by name keeps it).

`lifecycle-map.json` holds two decisions made after reading the 189 automatic links:
`openbsd` (the operating system) fitted the web server "OpenBSD httpd", whose CPE is the OS's,
and `oracle-jdk` fitted the generic "Java" technology, but Oracle's support dates are not
those of every JDK. The list is a starting point, not a review of all of them.

## Versions

`Document.Assess(technologyID, version, now)` finds the release line by components: `8.2.7` is
in `8.2` (and `8` if only that exists), `3.10.1` is **not** in `3.1`. The most specific line wins.
Lines that are names (`subscription`, `ubuntu-26.04`) match no version. Status is `eol`
(the `eol` date has come, or upstream says `true` without a date), `security_only` (`eoas` over,
`eol` not), otherwise `supported`. On the `eol` date itself the line is over.

## Measured (2026-11-30, `601e2967`, against `registry.json` of 2026-11-25)

- 490 products, 9463 release lines; 49 products have non-numeric line names.
- 189 linked automatically (CPE 104, name 85) and 187 after `lifecycle-map.json`; 296 have no
  technology (mostly not web: Kubernetes parts, JDK builds, phones, Windows editions); 5 ambiguous
  (`apache-spark`, `coldfusion`, `jira-software`, `tomcat`: two technologies each, not merged in
  the registry; `vinyl-cache`: its technology is already `varnish`).
- 79 of the 193 products that fit by name or CPE have a technology with a `version_extract` rule:
  these are the ones where the scanner can name the line. (Counted with a looser script before
  the tool existed; the tool links 189, and I did not recount.)
- I read the 189 links by eye and found two wrong (above). I did not check the other 187 against
  the sites, and did not check the dates themselves: they are upstream's.

## Not done

- The scanner reads the file only in `scan` (and `client.Options.Lifecycle`). Not in `batch`, the
  crawler, the HTML report or the statistics.
- No `owf source review` entry for endoflife.date: it is not in the importer catalogue.
- Cycles' extra fields (`supportedPhpVersions`, `codename`, ...) are not read.
- Tried on one real site (mr70.eu, own): none of its versions is in the file (Hugo is not in
  endoflife.date), so the positive case is covered by tests on the test site only.
