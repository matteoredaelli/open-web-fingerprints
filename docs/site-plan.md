# The public site: web observatory

Plan for the website built from `owfscan bot` results. This is the repo roadmap item
"separate repositories for the detection engine and the public site": the site lives
outside this repository, as a consumer of scan results (and later of `owfscan batch export`).

> **Built.** `owfscan site build` (see `docs/owfscan.md`) is the first generator: plain HTML from
> `bot.db` or a batch, with stats, technologies, categories, sites by letter and TLD, and, with
> `--sites`, one report per site. The Hugo plan below stays the option for a richer public site.
> It also has a **Technology roles** directory: a small, explicit mapping of detailed registry
> categories into application platforms, frontend, infrastructure, data and measurement, commerce
> and business, content and media, and security and trust. A technology can appear in more than
> one role; sites are deduplicated within each role. Categories remain visible as the source
> classification, and unmapped categories stay browsable under “Other”. This is navigation, not a
> claim that co-detected technologies form a stack or depend on one another.

## What it shows

Scan results are **facts**: technologies detected, third parties loaded, social profiles,
TLS, server headers, page language, freshness. The site presents them as an observatory
of the head of the web, in three levels, built in this order:

1. **Aggregate observatory** (no site-level data). Adoption rankings by technology and
   category, third-party ecosystem, social presence, TLS/server/protocol distribution,
   language and freshness. Numbers over the whole crawl, with the sample size always
   visible. This is the same spirit as `owfscan stats`: aggregates only.
2. **Per-technology directory** ("who uses X"). One page per technology: share of sites,
   categories, vendor, co-occurring technologies, the domains that use it (the list is
   site-level data; see the caveat below), and the confidence of the rule as recorded
   (lowest explicit value — agreement never raises it).
3. **Per-domain profiles** (opt-in, not yet). A BuiltWith-style page per domain. Blocked
   until the legal review: it exposes site-level data (titles, social handles, links)
   collected from sites that did not ask for it. Only after an explicit decision.

## What it never shows

- No verdict on a site: no risk grade, no "secure/insecure", no single score. Any
  ordering is a documented priority index, never a measure of security (same rule as
  `owfscan export --sort`).
- No contacts (the crawler drops them before saving).
- No confidence inflation: the value shown is the rule's own confidence; sources that
  agree are listed as provenance, not as evidence of reliability.
- The registry export's notice and its sources are shown on a method page (provenance
  is never lost; redistribution is guarded).

## Method page (always linked)

- How the data is collected: `owfscan bot` — home page only, `GET` only, robots.txt
  honoured, block lists, one result per domain.
- The bias, stated plainly: the frontier is seeded from a ranked list, so the sample
  is the **head of the web**, not the web. Percentages describe the sample.
- The first pass has no history; temporal charts (adoption curves, TLS migration)
  appear once the crawler's revisit results accumulate (`result_hash`,
  `last_changed_at`).

## Popularity sources

The seed is a top-1000 Tranco list today; CrUX (real Chrome visits) and others
are candidates. Choice: **no fused "super rank"** — Tranco already aggregates
DNS-based (Umbrella) and link-based (Majestic) lists, a fusion would add an
unmeasurable opinion, and comparing populations is more informative than
blending them. Design:

- `ranks.csv` sidecar next to the database: the full rank *vector* per domain
  (`domain,source1,source2,...`, meta lines carry list id and date; a third
  rank is just another column).
- `bot.db.rank` stays the frontier's working order only (fixed, documented
  formula, e.g. min of available ranks). The crawler never changes.
- The site generator joins the two and shows one column per source on
  technology pages, plus a "popularity sources" table on the method page.
- Sites discovered by the crawler are not in any list ("—"); that is data too.

## Content pipeline

`bot.db` (or `batch export` JSONL) → generator → Hugo content folder
(`web-observatory/`, dropped under the Hugo site's `content/`). The site is static:
deterministic pages, regenerated after each crawl, no backend, no tracking.

Structure:

```
web-observatory/
  _index.md           overview, headline numbers, links
  method.md           method, bias, provenance, notice, licence
  technologies.md     adoption rankings and categories
  third-parties.md    third-party ecosystem
  social.md          social presence
  infrastructure.md  TLS, server headers, protocols
  freshness.md        language and copyright-year freshness
  tech/
    _index.md         all technologies, ranked
    <slug>.md         one page per technology (level 2)
```

The generator is a local prototype script (Python) next to the bot database for now;
when the site repository exists it becomes a small deterministic Go generator there,
reading `batch export` output instead of the database.

Ranking downloads are local too, in the same directory:
`fetch-ranks.py` (Tranco: latest daily list id, then a top-N slice; honours
429/Retry-After, no key needed), `make-seed.py` (merge of `data/*.csv` lists
into `seed.txt` with the min-rank formula and the `ranks.csv` sidecar, with
optional DNS pre-filter against `bot.db`), and a `Makefile`
(`make ranks`, `make seed`, `make seed-bot`, `make site`). A new list is a
new `data/<source>.csv` in the same format (`rank,domain` rows plus a
`# source:id:date` meta line); nothing else changes.

## Licence

Everything this project writes is GPL-3.0-or-later, the site included. The scan
results embed upstream rule data under the registry's notice; the method page
carries both.

## Open choices

- Language of the site (English for now; the owner's site is Italian).
- Threshold for a technology page (currently: seen on ≥ 3 sites).
- Where trends live once revisit data exists (a `trends/` section or per-tech history).
- Level 3 profiles: waiting on the legal review of site-level publication.
- **The current export is unreviewed**: its notice says "internal use only:
  do not publish or redistribute". The public site must launch from a reviewed
  export (or after the source legal review), not from this one. The generator
  copies the notice to the method page so the state is always visible.
