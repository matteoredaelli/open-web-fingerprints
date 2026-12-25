# owfscan: user guide

`owfscan` looks at a web site and tells you what it finds: the technologies it
runs, with the evidence for each, the links on the page and the domains they point
to, and the social profiles and contact details it publishes.
It is a separate program from `owf`: it has no database and makes requests to the
network. Design, decisions and roadmap: [scan.md](scan.md).

**Status.** Working: `scan`, `links`, `social`, `observe`, `extract`. See
[What is not there yet](#what-is-not-there-yet) for the limits.

## Install and build

```sh
make build            # builds bin/owf and bin/owfscan
go install github.com/matteoredaelli/open-web-fingerprints/cmd/owfscan@latest
```

Requires Go 1.25. No other dependency at run time.

## Use only on sites you are allowed to scan

A scan is a normal HTTP request to the page you name, its favicon, and DNS and TLS
lookups of its host. Even so: scan your own sites, or sites whose owners allow it.
`owfscan` never logs in, never sends anything but GET requests, never tries paths
you did not name, and never runs the active probes of the registry.

## Commands

All commands that fetch a page take a URL. A bare host such as `mr70.eu` is tried
over https, and over http only if the connection cannot be made (a warning says
so). Add `--json` to any command for machine-readable output.

| Command | What it does | Requests |
|---|---|---|
| `owfscan scan <url> --registry FILE` | technologies with their evidence, plus links, domains, social profiles, contacts and the coverage of the rules | the page, its favicon, DNS lookups |
| `owfscan links <url>` | links of the page and the registrable domains they point to | the page |
| `owfscan social <url>` | social profiles, email addresses and telephone numbers | the page |
| `owfscan observe <url>` | the observation the rules read, as JSON | the page, its favicon, DNS lookups |
| `owfscan sbom <result.json>` | the technologies of a result as a CycloneDX 1.5 document (vendor, version, CPE) | none |
| `owfscan export <result.json> --format csv\|sarif` | one result as CSV (a row per technology) or SARIF 2.1.0 (header, cookie, https and end-of-life findings) | none |
| `owfscan batch export --db FILE --format csv\|jsonl\|sarif` | the same for a whole batch | none |
| `owfscan mcp --registry FILE` | a Model Context Protocol server with one tool, `scan_site` | what `scan` makes, for each call |
| `owfscan extract --url <page-url> <file\|->` | the same extraction as `links` and `social` on saved HTML | none |
| `owfscan site build --bot bot.db -o public` | a static web site from the results of a crawl or a batch (see [Building a site](#building-a-site-owfscan-site-build)) | none |
| `owfscan bot seed\|run\|status\|exclude\|filter` | the crawler: many sites over time, with block lists, robots.txt and a polite rate; see [bot.md](bot.md) | home pages of the domains it claims |

### Flags of the commands that fetch (and `scan`)

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | JSON output |
| `--cache-dir DIR` | `$OWFSCAN_CACHE` or none | keep responses on disk and reuse them |
| `--max-age D` | `24h` | how long a cached response is reused |
| `--timeout D` | `20s` | timeout of each request |
| `--allow-private` | off | allow private and local addresses (your own network) |
| `--insecure` | off | accept invalid TLS certificates (the certificate is still recorded) |

`observe` and `scan` also have `--no-dns`, `--no-favicon` and `--all-headers` (see
"What is left out of the output"); `observe` has `--html` (include the body; it is left out
by default). `scan` has `--registry FILE`
(env `OWFSCAN_REGISTRY`), `--min-health` and `-e/--evidence`. There is a hard cap of 5 MiB per body and at most 10 redirects.

## Scanning for technologies

`scan` applies the rules of a registry export to the page. The export is what
`owf export` writes ([redistribution.md](redistribution.md)); build one from the
sources you imported:

```sh
owf export --include-unreviewed -o registry.json   # internal use: the sources are unreviewed
owfscan scan https://mr70.eu --registry registry.json -e
```

The export is verified first against its manifest (schema, content hash, counts);
a damaged or edited file is refused. It may contain data of sources whose
redistribution has not been reviewed: `scan` uses it anyway and repeats the
export's notice in the result, which is then **not** meant to be published as
registry data.

Real output, abridged (a Hugo site on Netlify; export of Enthec, Recog and nuclei,
22178 rules):

```
https://www.mr70.eu/  (200, 1303 ms, cached)
registry sha256:d3fc565733b3: enthec-webappanalyzer, projectdiscovery-nuclei-templates, rapid7-recog
NOTICE: This export contains data from sources whose redistribution terms have not been reviewed. ...

TECHNOLOGIES (11)
NAME                VERSION  CONFIDENCE  BEST HEALTH  RULES  SOURCES
Google Analytics    GA4      0.50        unknown      2      enthec-webappanalyzer
  script_url                             unknown             "googletagmanager.com/gtag/js"
  script_content    GA4                  unknown             "gtag('config', 'G-"
Hugo                0.119.0  0.50        unknown      1      enthec-webappanalyzer
  meta_tag generator 0.119.0             unknown             "Hugo 0.119.0"
Let's Encrypt                0.50        unknown      1      enthec-webappanalyzer
  tls_cert issuer                        unknown             "Let's Encrypt"
Metatag CMS                  0.50        unknown      2      projectdiscovery-nuclei-templates
  response_headers                       unknown             "text/html" [group]
  html                                   unknown             "<meta name=\"generator\" content=\"Hugo 0.119.0\"" [group]
Netlify                      0.50        unknown      2      enthec-webappanalyzer
  http_header Server                     unknown             "Netlify"
  ...                                                       (Google AdSense, Tag Manager, HSTS, Open Graph, PWA, RSS)

LINKS: 86 to 9 domains (mr70.eu 78, creativecommons.org 1, fosstodon.org 1, ...)

SOCIAL    KIND     HANDLE
github    account  matteoredaelli
gitlab    account  matteoredaelli
mastodon  user     @matteoredaelli@fosstodon.org
x         user     matteoredaelli
youtube   channel  matteoredaelli

COVERAGE: 13967 of 22178 rules evaluated, 8061 could not be: needs a browser 5867, probe disabled 2174, pattern needs a backtracking engine 19, robots.txt not fetched 1
```

It runs in about 1.3 s, including the load and verification of a 34 MB export.

### How to read a result

- **Evidence.** Each technology lists the rules that matched: the kind of
  observation, the target (header name, selector, …), the text that matched (cut to
  300 characters), the rule's `health`, and its source. Rules of a group (several
  conditions that must hold together, from nuclei templates) are marked `[group]`
  and are listed together. Up to 50 rules are listed per technology; a warning says
  when there are more.
- **`health` is mostly `unknown`.** Almost no rule has tests ([validation.md](validation.md)),
  so "detected" means "a rule from a public project matched", not "confirmed".
  The example above shows it: `Metatag CMS` comes from a nuclei group whose conditions
  ("the response is text/html" and a generator meta tag) are met by any Hugo site.
  Look at the evidence before believing a technology; `--min-health ok` keeps only
  rules that have passing positive and negative tests (today a small minority).
- **`confidence`** is the highest confidence among the matching rules that are not
  `broken`. Several rules agreeing do **not** raise it: sources with a common
  ancestor are not independent evidence. It is a property of the rules, not a
  probability that the technology is there.
- **`version`** comes from the rules that read one: a regex with a capture group
  (Wappalyzer, Recog), a literal, or a version rule (nuclei extractors). If rules
  disagree, the rule with the best health, then the highest confidence, wins, and
  a `conflicting_versions` warning lists them.
- **Technologies with the same name** can appear twice (for example `PHP` from two
  sources): the registry does not merge records of different sources without a
  review.
- **Coverage.** `rules_total` is every rule of the export. `rules_evaluated` counts
  rules that were applied (matching or not). `rules_unsupported` counts rules that
  could not be applied, with the reasons in `skipped`:

  | Reason | Meaning |
  |---|---|
  | `needs a browser` | the rule reads a JavaScript variable, an XHR request or a DOM property (about a quarter of all rules) |
  | `probe disabled` | the rule needs a request to another path; probes are never run |
  | `pattern needs a backtracking engine` | a lookahead or similar that Go's RE2 cannot run |
  | `no DNS data`, `no TLS data`, `favicon not fetched` | the observation was not made (`--no-dns`, `--no-favicon`, plain http) |
  | `robots.txt not fetched` | not fetched |
  | `below the minimum health` | excluded by `--min-health` |
  | `cookie name is a pattern (inert upstream too)` | a cookie rule whose name has regex syntax (13 rules); the reference engines never match it either, see [validation.md](validation.md#findings-from-writing-the-corpus) |
  | `deprecated` | deprecated rules and technologies |
  | `invalid rule`, `not supported by the matcher` | a rule that does not compile, or an observation type the matcher does not know |

  The remainder (`total - evaluated - unsupported`) are version rules of
  technologies that were not detected: they have nothing to read.
  A technology can be missing because its rules were skipped, not because it is
  absent. Compare the coverage with what you expect.

## Examples

### Links and domains

```
$ owfscan links mr70.eu
https://www.mr70.eu/: 86 links, 9 domains

DOMAIN                 LINKS  INTERNAL  EXAMPLE
mr70.eu                78     true      https://www.mr70.eu/index.xml
creativecommons.org    1      false     https://creativecommons.org/licenses/by/4.0/
fosstodon.org          1      false     https://fosstodon.org/@matteoredaelli
github.com             1      false     https://github.com/matteoredaelli
gitlab.com             1      false     https://gitlab.com/matteoredaelli
googlesyndication.com  1      false     https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-…
googletagmanager.com   1      false     https://www.googletagmanager.com/gtag/js?id=G-…
twitter.com            1      false     https://twitter.com/matteoredaelli
youtube.com            1      false     https://youtube.com/matteoredaelli
```

A link is internal when it points to the same *registrable domain* as the target
(`mr70.eu` for `www.mr70.eu`). The domain is computed with the public suffix list,
so `blog.example.co.uk` belongs to `example.co.uk`.

### Social profiles and contacts

```
$ owfscan social mr70.eu
PLATFORM  KIND     HANDLE                         FOUND VIA
github    account  matteoredaelli                 a
gitlab    account  matteoredaelli                 a
mastodon  user     @matteoredaelli@fosstodon.org  rel-me
x         user     matteoredaelli                 a

CONTACT  VALUE
```

(The page publishes no email address or telephone number.)

### The observation

```
$ owfscan observe mr70.eu            # no body, no headers that change on every call
{ "page":        {... "status": 200, "redirects": [...], "headers": {...}},
  "host":        {"ips": [...], "dns": {"NS": [...]}, "tls": {"issuer": "CN=YE2,O=Let's Encrypt,C=US", ...}},
  "observation": {"headers": {...}, "cookies": {...}, "favicon_hashes": {"md5": "…", "mmh3": "…"}, ...},
  "warnings":    [] }
```

This is exactly what the registry's rules are applied to. Saved to a file, it is
the input of a validation case made from a real page (mind the licence of the page
before keeping it in a repository).

### Saved HTML, offline

```sh
owfscan extract --url https://www.example.org/ page.html          # text
curl -s https://www.example.org/ | owfscan extract --url https://www.example.org/ --json -
```

`--url` is the address the page came from: relative links are resolved against it
(and against the page's own `<base href>`), and links to its registrable domain
are internal.

## What is extracted

### Links

From `a`, `area`, `link`, `script`, `iframe`, `form`, `img` and `source`
(including every URL in `srcset`). Each link records its kind, the `rel` of the
element, the registrable domain, whether it is internal, and the page it was found
on. URLs are made absolute and comparable: scheme and host in lower case, no
fragment, no credentials, no default port, a path of at least `/`. Ignored:
`javascript:`, `data:`, bare `#fragment`, empty values, CSS `url()`. The same URL
found by two kinds of element is two links; the same URL on two pages is two links.

### Domains

One entry per registrable domain: number of links, whether it is internal, up to
three example URLs. The target's own domain comes first, then by number of links.

### Social profiles

Read from `<a>`/`<link>` elements, from `<meta name="twitter:site">` and
`twitter:creator`, from JSON-LD `sameAs`, and from links marked `rel="me"`. The
result says *how* each profile was found (`a`, `link`, `meta`, `jsonld`,
`rel-me`). The same account found in several ways is one profile.

Only URLs that *are* profiles count. Share links, intents, posts and product pages
are not profiles: `linkedin.com/shareArticle`, `twitter.com/intent/tweet`,
`facebook.com/sharer/sharer.php`, `instagram.com/p/…`, `github.com/features` and
similar are ignored. Handles are normalised (lower case unless the platform is
case-sensitive) and each profile gets a canonical URL.

| Platform | Hosts | Kinds |
|---|---|---|
| linkedin | linkedin.com | company, user, school, showcase |
| github | github.com | account |
| gitlab | gitlab.com | group, account |
| bitbucket | bitbucket.org | account |
| facebook | facebook.com, fb.com, fb.me | profile, group, page |
| instagram | instagram.com, instagr.am | user |
| x | twitter.com, x.com | user |
| tiktok | tiktok.com | user |
| threads | threads.net, threads.com | user |
| bluesky | bsky.app | user |
| snapchat | snapchat.com | user |
| reddit | reddit.com | subreddit, user |
| pinterest | pinterest.com (and country domains) | user |
| tumblr | `<name>.tumblr.com` | blog |
| weibo | weibo.com | user |
| vk | vk.com, vk.ru | page |
| youtube | youtube.com, youtu.be | channel (`@handle`, `channel/UC…`, `c/`, legacy `/name`), user |
| vimeo | vimeo.com | user |
| twitch | twitch.tv | channel |
| soundcloud | soundcloud.com | user |
| spotify | spotify.com | artist, show, user |
| flickr | flickr.com | user |
| telegram | t.me, telegram.me, telegram.dog | account, invite |
| whatsapp | wa.me, chat.whatsapp.com, whatsapp.com | number, invite, channel |
| discord | discord.gg, discord.com | invite |
| behance | behance.net | user |
| dribbble | dribbble.com | user |
| medium | medium.com, `<name>.medium.com` | user, publication |
| stackoverflow | stackoverflow.com | user |
| dockerhub | hub.docker.com | user, organization |
| npm | npmjs.com | user, organization |
| pypi | pypi.org | user |
| crunchbase | crunchbase.com | company, person |
| xing | xing.com | company, user |
| okru | ok.ru | group, user |
| googleplay | play.google.com | app, developer |
| appstore | apps.apple.com, itunes.apple.com | app, developer |
| mastodon | any host, only on a `rel="me"` link | user |

Notes:

- `github`, `gitlab`, `bitbucket` and `telegram` say `account`: a URL does not tell a
  user from an organisation.
- Mastodon has no fixed host. `/@name` on an unknown host is a profile only when the
  page links to it with `rel="me"`, because `/@name` is also how Medium and TikTok
  write theirs. The handle is `@name@host`.
- Google Play and the App Store are listed because they identify an organisation's
  apps; they are not social networks.

### Contacts

- **Email:** from `mailto:` links (several addresses allowed, `?subject=` dropped),
  JSON-LD `email`, and the visible text of the page. Lower-cased and validated.
  Strings that look like addresses but are file names (`logo@2x.png`) and obfuscated
  forms (`name [at] host`) are not addresses.
- **Phone:** from `tel:` links, JSON-LD `telephone` and `og:phone_number`. Only the
  digits and a leading `+` are kept; a leading `00` is read as `+`; a number without
  an international prefix keeps its national form because the country cannot be
  known. Numbers of 6 to 15 digits only. Telephone numbers in running text are not
  read (too many false positives).

## Output reference

`links`, `social`, `extract` and `observe` print parts of the result defined in
[scan.md](scan.md#result): [`scan/result.go`](../scan/result.go), the JSON Schema
[`schemas/scan-result.schema.json`](../schemas/scan-result.schema.json) and two
examples in [`examples/`](../examples/) (one of them, `scan-result-homepage.json`,
is *invented* to show the full shape, including technologies; it is not a real scan).

## What the scanner does to the network

| Rule | Behaviour |
|---|---|
| Methods | `GET` only. The one other thing sent is the TLS ClientHello of `--jarm` (below): ten handshakes that are never completed |
| Which URLs | the one you give, its redirects, the favicon, and with `--depth` a few more pages (below); with `--checks`, `--site-files` or `--delivery`, a few fixed paths (each section says how many) |
| Redirects | followed up to 10 times, recorded; only to http and https |
| Size and time | 5 MiB per body, 20 s per request (both can be changed in code, the timeout with `--timeout`) |
| Addresses | loopback, private ranges, link-local (including the cloud metadata address `169.254.169.254`), CGNAT and unique-local addresses are refused when connecting, **including after a redirect**; `--allow-private` lifts this for your own network |
| Proxy | the environment's proxy settings are ignored |
| Identity | `User-Agent: owfscan (+https://github.com/matteoredaelli/open-web-fingerprints)` |
| Not done | probes, form submission, login, JavaScript |
| Cookies | kept in memory for the duration of the command, not stored |
| Cache | with `--cache-dir`, responses are stored on disk with the hash of the body; a damaged entry is ignored; 5xx answers are not stored |

Because the cache is plain files, do not point it at a shared location if the pages
you fetch are private.

## Reading more than one page (`--depth`)

By default only the page you name is read, so a profile or an address that appears
only on `/contact` is missed. `--depth N` (for `scan`, `links` and `social`) follows
links up to N levels, with these limits:

- **Which pages.** Only ordinary links (`<a>`) to the same registrable domain, over
  http or https, without a query string, that are not files (pdf, images, archives,
  feeds...). **All** of them are followed, subdomains of the same registrable domain
  included (`blog.example.com`, `/blog/...`). Pages whose path contains a word that
  usually marks a page with company details (`contact`, `contatti`, `kontakt`, `about`,
  `chi-siamo`, `impressum`, `legal`, `press`, `careers`, `team`, `support`, `privacy`...,
  in several languages) come first, then the others by address. Because of `--max-pages`
  the order decides what is read: raise it to read more. The word list is in
  `internal/scan/scanner/crawl.go`.
- **`robots.txt`.** Read once per host before any further page, with the rules of
  RFC 9309 (the group for `owfscan`, else `*`; longest rule wins; `Allow` wins a tie).
  A page it disallows is not fetched. If the file cannot be read because of a server
  error, nothing more is fetched from that host (the site cannot be asked), and a
  warning says so; a missing file (404) allows everything. `--ignore-robots` lifts
  this, for your own site. **The page you name is always fetched.**
- **Pace.** `--delay` (default 500 ms) before each further page, or the site's
  `Crawl-delay` if larger, at most 10 s. Requests are sequential.
- **Size.** `--max-pages` (default 50, at most 200) in total; a warning says when it stopped there.
- **Safety.** The same rules as for the first page: public addresses only, also after
  a redirect. A page that redirects to another site is dropped.
- **Result.** Technologies found on several pages are one record whose evidence says
  which page each item comes from; confidence is the highest, and if pages give
  different versions the most confident is chosen and a warning lists them. Links,
  socials and contacts say where they were found. The coverage counts rules once, not
  once per page; host-level observations (DNS, TLS, favicon, `robots.txt`) come from
  the first page.

With `--depth` the `robots.txt` file is also an observation, so the one rule that needs
it is evaluated. Without `--depth` it is not fetched.

On `mr70.eu` (my own site), `--depth 1` read the home page and `/contact/` in about 3 s
and added the contact email address that the home page does not have.

## Running the page in a browser (`--browser`)

About a quarter of the registry's rules (js_global, XHR) cannot be answered from the HTML:
they look at JavaScript variables and at the requests a page makes. `--browser` opens the
**first page** in headless Chrome (installed separately; `--chrome PATH` or
`OWFSCAN_CHROME` if it is not in the usual places) and reads, after the load and a 2 s
pause for late scripts:

- the global variables the rules look for (their dotted paths come from the registry, so
  only those are read, as strings for strings, numbers and booleans);
- the URLs of the `fetch`/XHR calls the page made;
- the **host names of every request** the page made (scripts, images, beacons too), for the
  `request_host` rules of OpenTechalyzer: lower-case, without duplicates, and including requests
  that the proxy refused, since they say what the page tried to reach;
- the DOM after the scripts ran. This **replaces** the page source for the rules and for
  the extraction of links, social profiles and contacts, so what scripts add is found
  (and a rule on something that only exists in the source, such as a comment a script
  removes, may stop matching).

On `mr70.eu` with the registry of this repository: technologies 11 → 13 (Funding Choices,
Priority Hints), rules evaluated 12739 → 18648 of 22418. `pirelli.com` 7 → 15 and
`michelin.com` 9 → 16 (jQuery 3.2.1, Lodash, RequireJS 2.3.5; Didomi, Matomo, Kameleoon,
Piano, Svelte). The coverage line then says what is still not read: `needs a browser 2`
(rules on DOM properties, `::prop(...)`) and the rest as before.

Running a site's JavaScript is not the same as reading its HTML, so the browser is held
to the scanner's rules **by construction**:

- All of its traffic goes through a proxy the scanner runs. The proxy refuses non-public
  addresses when it connects (after DNS, so redirects and DNS rebinding do not help),
  counts requests and stops at 300. The result says how many were made and how many were
  refused.
- Chrome is started with its own DNS, QUIC and WebRTC off, so nothing goes around the
  proxy; downloads are denied, extensions, sync and background networking are off, and
  the profile is a temporary directory that is removed afterwards.
- Nothing is clicked, typed or submitted. The identifying User-Agent is used.
- `--browser-timeout` (default 30 s) bounds the run; a page that is still loading gives
  what it has, with a warning.
- If Chrome cannot be started, `--browser` is an **error**, not a quiet fall back.

The result's `browser.resources` lists the hosts the page asked for with the number of requests by
kind (document, script, stylesheet, image, font, xhr, fetch, media, other), without URLs, because URLs
often carry identifiers. `in_html` is false for a host that the page's own markup does not mention:
scripts, or resources loaded by other resources, brought it in. `third_party` says whether its domain is
not the site's. This is what the static `third_parties` cannot see.

`--browser-pages N` (1 to 5, with `--browser` and `--depth 1` or more) opens the first N pages of a crawl in the browser, not
only the first: a rule that reads a JavaScript variable or a call then also sees pages that build them with scripts. Each page costs a
run (its load, the 2 s pause and the requests its scripts make), so the scan is slower by about that much per page. `browser.pages`
says how many were opened; `requests` and `blocked` count all of them, while `globals_found` and `resources` are the first page's.
A page the browser could not open stays as it was fetched, with a `browser_failed` warning.

`owfscan batch run --browser` (also `--chrome`, `--browser-pages`) does the same for every site of a list: one Chrome is started per
scan, so `--workers` browsers run at once and a list of a thousand sites takes a long time. Lower `--workers` and `--rate` first. The
proxy limits (non-public addresses refused, 300 requests) hold for each page, and the TOML file's `[browser]` limits apply.

`--screenshot FILE` (with `--browser`) writes a PNG of the first 1280x800 pixels to the file (mode 0600).
The image is not in the result, only its path and size. It shows what the site showed, including
people and personal data in some cases: keep it as private as the page needs.

Limits: only the first page is run (pages added by `--depth` are read as plain HTML);
a run is **not deterministic** (two runs of `pirelli.com` differed by one library, a
carousel that loads late); a hostile page can define a global to look like something else,
as it can for any script-based detector; and shared global names give false positives
(on `pirelli.com`, `Underscore.js` was reported with Lodash's `_.VERSION`, because both
define `_`; the reference engines solve this with `excludes` between technologies, which
the registry does not carry yet).

## Related domains (`--related`, `owfscan related`)

Domains that **may** belong to the same owner as the target, with what ties each to it. It
says what two sites have in common; it never says who owns them. A domain with the same name
can be someone else's, and an agency can share an account across clients.

Candidates come from what the target says about itself (nothing is guessed yet):

- the external domains its home page links to (social platforms left out);
- the domains it declares as other-language versions (`<link rel="alternate" hreflang>`);
- the other names in its TLS certificate.

Each candidate's home page is read (the same limits as friend domains: `robots.txt` always
honoured, a pause, `--related-max` sites at most, non-public addresses refused) and compared
with the target's. The evidence, **strong** signals first:

| Evidence | Strength | Meaning |
|---|---|---|
| `cert_org` | strong | its certificate names the same organization (`O=`) as the target's |
| `cert_san` | strong | the target's certificate lists it |
| `site_verification` | strong | the same Google/Bing/Facebook/Yandex ... ownership token in a meta tag (shown shortened) |
| `analytics_id` | strong | the same Tag Manager or Analytics identifier (GTM-, G-, UA-) in a script or frame |
| `hreflang_home` | strong | the target declares it as an alternate version of itself |
| `linked_from_home`, `links_back`, `hreflang_back` | medium | the home pages link to each other, or it declares the target as an alternate |

A domain with at least one strong signal, or whose home page and the target's link to each
other, is `probable`; the rest are `candidate`. `related.probable` lists the probable ones by
name, the short answer; `related.domains` has the evidence for each.

Results (read on 2026-11-20; a home page each, nothing else):

- `michelin.com`: `michelin.fr` is `probable` (the same certificate organization,
  "Manufacture Française des Pneumatiques Michelin", and the link). `cloudimg.io`, an image
  service, stays a `candidate` and unreachable. `michelin.it` and the other country domains
  are **not found**: nobody links to them from the home page.
- `pirelli.com`: `pirelli.cn` has the same certificate organization and the same
  analytics identifier. `fondazionepirelli.org`, `pirellidesign.com` and
  `pirellihangarbicocca.org` are `probable` only because the home pages link to each other
  (no strong signal).

### Other TLDs of the same name (`--related-tlds`)

Off by default, because it means contacting names nobody pointed to. With `--related-tlds`
the target's name is tried under ten other suffixes (`com org net eu fr it de es co.uk nl`,
the target's own left out; `--related-tlds-list it,fr,...` replaces the list). Each name is
looked up in DNS (also with `www.`); the ones that do not exist are not contacted. The others
are read like any candidate (robots.txt, pause, `--related-max`) and compared. A name that
exists carries only a **weak** signal (`name_variant`): anyone can register it. What decides is
the rest: a certificate with the same organization, a shared token or identifier, or a home
page that redirects to the target (`redirects_to_target`, strong). A name variant that merely
links to the target stays a `candidate`. The default list is a judgement about where companies
register their names, not a measure. It needs DNS (`--no-dns` refuses it).

Results (read on 2026-11-20):

- `michelin.com`: 9 names tried, 7 exist. `michelin.co.uk`, `.de`, `.es`, `.fr`, `.it` and
  `.nl` are `probable`: the same certificate organization ("Manufacture Française des
  Pneumatiques Michelin") and a link back to `michelin.com`. `michelin.eu` exists but did not
  answer (timeout), so it stays a `candidate`.
- `wikipedia.com` (which redirects to `www.wikipedia.org`): 24 candidates, 18 `probable`.
  Eleven sister projects (`wikibooks.org`, `wikidata.org`, `wikimedia.org`, ...) through the
  certificate and the links; `w.wiki` and `wmfusercontent.org` through the certificate alone;
  `wikipedia.co.uk`, `.es`, `.eu` and `.com` because they redirect to the target.
  `wikipedia.de` is a `candidate` (the name exists and links to the target, nothing stronger),
  and `creativecommons.org` is a `candidate` (only linked). Six name variants were not read
  because of the limit of 20 (`not_checked`).

Limits: a signal that is only on a page other than the home page is missed; a site that
builds its links with JavaScript needs `--browser` (the first page is then the rendered
one); and a certificate that names no organization (most free certificates) gives no
`cert_org`. Trying other TLDs of the same name (`michelin.it`) is not done yet and would be
an option, because it means contacting names nobody pointed to.

## Header and mail checks (`--checks`)

`owfscan scan --checks` adds a `checks` object to the result (and a "Checks" section to the
HTML report). They are fixed code, not registry rules, and kept apart from `technologies`. At
most two requests are added: `GET /robots.txt` (when the crawl did not read it, as with one page) and
`GET /.well-known/security.txt` (skipped if robots.txt asks crawlers to stay away from it; with `--ignore-robots`
it is sent anyway): the headers and connection are those of the first response, and the mail part is DNS only (it needs DNS, so not with `--no-dns`,
and it is skipped when the target is an IP address). `owfscan batch run --checks` (and `make tranco CHECKS=1`)
does the same for every site and `owfscan stats` then aggregates it (see below).
There is no score: each item has a status (`ok`, `weak`, `missing`, `info`) and a short reason,
and says what was seen compared with the usual recommendation.

- **Headers** (`checks.headers`): Strict-Transport-Security (max-age of at least 180 days; only
  meaningful over https), Content-Security-Policy (weak when scripts allow `'unsafe-inline'`
  without a nonce or hash, `'unsafe-eval'`, `*`, `data:` or `http:`, or are not restricted at all;
  a report-only policy is `info`), X-Frame-Options (or CSP `frame-ancestors`), X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy and the Cross-Origin-* policies (optional), and the headers that
  disclose software (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`; weak when they carry
  a version). Cookies: `Secure`, `HttpOnly`, `SameSite`; names and attributes only, never values.
  Only the first page is read, a CDN can vary headers by client, and a policy can be set in a `<meta>`
  tag: a missing header is a fact about that answer, not about the whole site.
- **Mail and DNS** (`checks.mail`, for the registrable domain): MX (and null MX), NS, SPF (final
  qualifier, number of lookups in the record, includes), DMARC (policy, subdomain policy, `pct`,
  report addresses), DKIM (a short list of common selectors; DKIM selectors cannot be listed, so
  "none found" is not "none"), MTA-STS, TLS-RPT and BIMI records. Services are recognised from fixed lists
  of host names (`internal/scan/checks/providers.go`): a mailbox provider from MX, senders from SPF
  `include:`, the DNS provider from NS. A service not in the lists is not shown. A lookup that fails
  (timeout, server error) becomes a warning `check_dns_*` and the item is left out, never reported as
  missing. A domain with no MX gets `info`, not `missing`, for SPF and DMARC. This is about 20 DNS queries.

- **SPF tree:** the `include:` and `redirect=` targets are followed (breadth first, each host once, at
  most 20 queries) and `total_lookups` counts the lookups of the whole tree: the standard allows 10 and a
  record over it fails at receivers. An include with a macro (`%{d}`) cannot be resolved without a sender and
  leaves `tree_complete` false, as does a failed lookup or the query limit: the total is then a lower
  bound. Senders behind nested includes are recognised too.
- **Connection** (`checks.transport`): protocol (HTTP/2), TLS version, ALPN, an `Alt-Svc` offering `h3`
  (advertised, not used: the page is not fetched over HTTP/3), days left on the certificate. TLS older than 1.2,
  an expired certificate or an http page is `weak`.
- **Published files** (`checks.policies`): from robots.txt, how many `Sitemap` lines and, for a short list of
  AI crawlers (`GPTBot`, `ClaudeBot`, `CCBot`, `Google-Extended`...), whether the file bans each from the whole
  site and whether it names it (a blanket `User-agent: *` ban is shown but not "named"); from security.txt
  (RFC 9116), whether it is there as `text/plain` with a `Contact`, how many contacts (values are not kept) and
  whether it has expired or lacks `Expires`. A site that answers every path with its home page does not count
  as having one.
- **CAA and DNSSEC** (`checks.mail.caa`, `checks.mail.dnssec`): asked with a DNS library (`miekg/dns`,
  `internal/scan/dnsx`) because the standard library cannot, to the servers of `/etc/resolv.conf`. CAA lists the
  authorities allowed to issue (`info` when absent: it is a recommendation, not a rule). DNSSEC reads the DNSKEY records of
  the zone and the DS record at the parent: `ok` when both exist, `weak` when only one does or when a validating resolver
  refuses the zone, `info` when unsigned. `validated` is true only if the resolver sets the AD flag; most
  office and home resolvers do not, and then the signatures were **not** checked here. Three extra DNS queries, no HTTP.
- **Resolver caveat:** a resolver can answer "nothing" to a query that is too big or too rushed. The records whose
  absence is a finding (SPF, DMARC, MX) are asked again once before they are reported missing; a doubtful
  answer in a large batch can still be wrong, so read single misses with that in mind.

### In the statistics

`owfscan stats` adds a `checks` object (and a "Checks" block in `--html`) when the scans have checks. Each
list says its own denominator: header, connection, cookie and file shares are of the sites with a header review;
SPF, DMARC, mail-record and provider shares are of the sites **with a mail exchanger**; DNS providers are of the
domains reviewed. Provider names seen on fewer than `--min-sites` sites are not named, and AI crawlers are counted
only when the file names them. DKIM is a lower bound (only common selectors are tried).

Not done yet: CAA and DNSSEC (the standard library cannot query them), ASN and country of the IP (needs an
offline database), the redirect chain, and a check of the sitemap file itself.

## Support status of versions (`--lifecycle`)

`owfscan scan --lifecycle lifecycle.json` adds to each detected technology that has a **version** the
support status of its release line, read from a file written by `owf lifecycle build`
(`docs/lifecycle.md`). It is a lookup in a local file: nothing is fetched and no request is added.

```
owf lifecycle build --registry registry.json --include-unreviewed -o lifecycle.json
owfscan scan https://example.org --registry registry.json --lifecycle lifecycle.json
```

In the result (`--json`) a technology gets `lifecycle` (`product`, `cycle`, `status`, `eol`, `eoas`,
`latest`) and the result gets `lifecycle_source` (source, revision, licence, `redistributable`, notice).
`status` is `supported`, `security_only` (active support is over, life is not) or `eol`, judged at
the time of the scan. The text output lists them under LIFECYCLE.

- **A calendar, not a verdict.** The dates are the maintainers' (endoflife.date). A distribution may
  keep fixing a line its maintainers dropped, and a site may hide or fake its version.
  Nothing here says that an installation is vulnerable or safe.
- Only a technology **with a version** that falls in a numeric release line of the file gets one:
  `8.2.7` is in `8.2`; `3.10.1` is not in `3.1`. A name without a version gets nothing.
- A file built for another registry export is used (technology IDs are stable) and the result has
  the warning `lifecycle_other_registry`.
- The source is `unreviewed` for redistribution; the result repeats the notice.
- Also in the HTML report (a badge on each technology and a line in "Worth a look"), in
  `batch run --lifecycle` (stored with each result) and in `owfscan stats --lifecycle` (see below).
  Not in the crawler (`bot`).
- The Go API: `client.LoadLifecycle(path)` and `Options.Lifecycle`.

### In the statistics

`owfscan stats --lifecycle lifecycle.json` works on results **already stored** in a batch: no site is
scanned again. It counts the sites whose worst version is `eol`, `security_only` or `supported`, per
technology and per release line ("PHP 7.4 (eol)"). Each version is judged at the time of its own scan.
A batch made with `batch run --lifecycle` carries the status in its results and needs no flag.

What it cannot tell: a rule that reads the wrong version gives a wrong line. In a first run on 165 home
pages (2026-11-30) one clear case turned up: `vk.com` answers `KPHP/7.4.127924` and the PHP rule, not
anchored, read "PHP 7.4". A first component that is not plausibly a major version (`05187`, `20240115`)
gets no line. Treat the shares as an upper bound until the rules are tested.

## What the page says about itself, and `--extract`

Every page read has `facts`, taken from its HTML with no further request: `title`, `description`,
`lang`, `canonical`, `robots_meta`, a few Open Graph values (`title`, `type`, `site_name`), the
`@type` values of JSON-LD blocks, `hreflang` languages, RSS and Atom feeds, the first five `h1`
and the number of `h1` and `h2`. The text mode prints the title, the first headings and a line of
the rest; the HTML report has a "The page says" section.

`--extract SELECTOR` (repeatable, at most ten, also in `batch run`) reads what you ask for with a CSS
selector, on every page read:

```
owfscan scan https://example.org --extract h1 --extract 'h2::text' \
  --extract 'a.cta::attr(href)' --extract 'meta[name=keywords]::attr(content)'
```

The suffixes are those of the `dom` rules of the registry: none or `::text` for the text of the
elements, `::attr(name)` for an attribute (the raw value, not resolved against the page). A selector
only reads: nothing is executed, `::prop` (needs a browser) is refused, and one that does not parse
is an error before any request. A selector that matches nothing on a page is not listed for it. At
most 50 values of 300 characters are kept per selector and page; `total` says how many elements matched.

**It is the site's text.** Titles and headings are written by whoever runs the site, so they are
untrusted: they are cut short, have no control characters (an ANSI escape in a title would rewrite
a terminal), are escaped in the HTML report and must never be treated as markup or as instructions.
They are site-level data, like contacts: kept in a batch's stored results and **never** in
`owfscan stats`, which does not read them (a test checks it).

## Third parties (`third_parties`, `--list`)

Every result lists the **other registrable domains the pages load something from**, read from the HTML
that was already fetched (no request is added): `script`, `frame`, `stylesheet`, `image`, `preload`,
`preconnect` and `form`. A domain with a script or a frame is marked `active`: it can run code or show
content in the page; an image or a style sheet cannot. What a script loads later, or what `--browser`
saw, is not in the list. Each domain carries the detected technologies whose evidence names it (a rule
that matched a script there), which needs no extra data.

`googleapis.com` is a public suffix, so `fonts.googleapis.com` and `ajax.googleapis.com` are two domains.

**Lists are yours.** `--list category=format:path` (repeatable; formats `hosts`, `domains`, `adblock`;
categories `adult gambling malware phishing ads tracking other`) marks the domains found on a list you
downloaded; the first list that has the domain is named. The project ships **no** list, on purpose: the
well-known category lists carry licences this project cannot pass on (Disconnect's is CC BY-NC-SA 4.0,
non-commercial and share-alike, incompatible with GPL-3.0-or-later), and choosing a list is a decision of
whoever runs the scan. Check the licence of yours. A mark says a domain is on a list, not that it does harm.

```
owfscan scan https://example.org --registry registry.json --list tracking=adblock:easyprivacy.txt
```

`owfscan stats` aggregates them too (domains most sites load from, those that run code, the technologies
behind them), also for batches made before this existed: it reads the links stored in each result. A
domain is named only when at least `--min-sites` sites load from it. `batch run` takes `--list` as well.



## Page hygiene, identifiers, freshness and legal data

These come from the HTML already fetched (no request is added), except where noted. They are facts to
read, never a score or a verdict.

- **How the page is built** (`pages[].hygiene`): images (total, without `alt`, `loading=lazy`, WebP or
  AVIF), scripts (third-party ones, those with `integrity`, those in the head that block the parser, async,
  defer, inline), `target=_blank` links without `noopener`, `http://` resources on an https page (mixed
  content), viewport meta, web app manifest, icon links, and each form (method, the registrable domain it
  submits to, password field, file upload, number of fields; never a value).
- **Identifiers** (`identifiers`): Google Analytics (`G-`, `UA-`), Tag Manager (`GTM-`), Ads (`AW-`),
  AdSense (`pub-`), Facebook pixel, Hotjar, Microsoft Clarity and Matomo (host and site number), found in
  the source by fixed patterns of their format. A `G-` code counts only where a Google tag loads or is
  configured. `owfscan related` compares the same identifiers between candidate domains (a shared one is
  strong evidence). Statistics count them by kind only, never the value.
- **Freshness** (`freshness`): the latest year next to a © sign or "copyright", the `Last-Modified` header
  of the first page and, with `--site-files`, the newest feed entry and sitemap `lastmod`. Each is weak on
  its own.
- **Legal data** (`legal`, only with `--legal`): VAT numbers written next to a label (VAT, P.IVA, USt-IdNr,
  TVA, NIF/CIF) and the links to privacy, cookie, terms and imprint pages. It is off by default because a
  VAT number can identify a person. The format is not checked against a register and nothing is looked up.
- **Patch lag** (`technologies[].lifecycle.behind_latest`, with `--lifecycle`): true when the detected
  version is older than the newest release of its line in the lifecycle file (PHP 8.2.1 while 8.2 has reached
  8.2.36). A version without a patch level ("8.2") is not judged. `owfscan stats` counts `compared` and
  `behind_latest` per technology.

## Site files and delivery (`--site-files`, `--delivery`)

Two opt-in flags (also on `batch run`) that make a few more `GET`s, always honouring `robots.txt` and the
pause between requests. They fill `checks.files` and `checks.delivery` (they are not part of `--checks`,
whose limit of two extra requests stays as it was).

- `--site-files` (at most five requests): the **sitemap** (the first `Sitemap:` line of robots.txt on the
  same site, else `/sitemap.xml`; plain or gzip): index or not, number of URLs, `lastmod` range, `hreflang`
  languages; only counts and dates are kept, not the addresses. **ads.txt** (seller records, distinct ad
  systems), **llms.txt** (size, links), **humans.txt** (presence) and the first **feed** the home page links
  to (format, items, newest and oldest date; `truncated` when the file exceeds the 5 MiB read, so the count is a lower bound). A path that robots.txt disallows is not requested.
- `--delivery` (at most three requests to the home page): where **`http://`** of the host leads (https or
  not, hops, permanent), what the **other form of the host name** does (www for an apex, apex for www: redirects
  to the scanned name, serves the page too, does not resolve), the **compression** of the first answer
  (gzip) and whether the server picks **br or zstd** when offered, **IPv4/IPv6** (A and AAAA records the scan
  already looked up) and the **caching headers** (Cache-Control with max-age, ETag, Last-Modified).

## Networks (`--asn`)

`--asn FILE` adds, for each address of the host, the AS number, organisation and country (`host.asn`). The
project ships **no database**: give a file in the format of iptoasn.com's `ip2asn-combined.tsv` (plain or
`.gz`; tab-separated `range_start range_end AS_number country AS_description`; that service dedicates the
data to the public domain, check the terms of the one you use). Nothing is fetched and a file that does not
parse is refused. A CDN or proxy hides where a site is run: the answer is the network of the address, not
of the owner. `owfscan stats` counts networks (named from `--min-sites` sites) and countries.

### In the statistics

`owfscan stats` adds three blocks, each with its own denominator and none with a site-level value: `pages`
(what the home pages declare and how they are built, languages and JSON-LD types from `--min-sites` sites,
identifiers by kind, freshness), `delivery` (shares of the sites asked with `--site-files` and with
`--delivery`) and `hosting`. A test checks that no title, identifier value or address reaches them.

## Comparing, grouping and reviewing results

- **`owfscan diff before.json after.json`** compares two results written by `scan --json`: technologies
  and versions (and their support status), identifiers, third parties, linked domains, what the page says,
  the host and certificate, the checks. Nothing is fetched. A difference is a fact about two observations
  (an upgrade, a downgrade or another server answering); a note says when the registries or the domains differ.
  `--json` gives the same as data.
- **`owfscan cluster --db batch.db`** links the sites of a batch that share an identifier (Google Analytics,
  Tag Manager, AdSense, Facebook pixel, Hotjar, Clarity, Matomo) or name the same organization in their
  certificate; links chain (A-B and B-C make one group). Each group lists what links it. A key on more than
  `--max-key-sites` (25) sites is ignored as too common and listed. A fixed list of placeholder values —
  documentation examples that pages copy verbatim, so they belong to no one — never links and is listed
  under `placeholder_keys`, on however many sites it was seen (the list starts with Google's AdSense example
  `pub-1234567890123456`, seen on three unrelated news sites in the first Tranco run; a value is added only
  with evidence from a real run). It is evidence, not proof of ownership, and
  it names sites: it is site-level data, kept apart from `stats`.
- **`owfscan batch rules --db batch.db`** lists the registry rules that matched on most sites, with technology,
  source and health. A rule on a large share of sites may be right or a false positive: it says where to look.
  A scan is not a test, so the counts never change a rule's health. Evidence is capped per technology when scanning
  (`--max-evidence`), so the counts are lower bounds.
- **Size and speed in `stats`** (`pages.weight`): median and 90th percentile of the home HTML size, the time of the
  first response (cached responses are left out), and the number of scripts, style sheets, images and frames its HTML
  asks for. It is the page as the scanner got it (no JavaScript, nothing loaded) from one machine: to compare lists,
  not to judge a site.

## What a crawl reports (`crawl`, `--from-sitemap`, `--languages`)

With `--depth` the result has a `crawl` object, and each technology says on how many pages a rule of it
matched (`pages`, shown as `2/9` in the text output): the CMS is on all of them, a widget on one.

- **Coverage.** Pages read, addresses of the site known (links of the pages read and the sitemap), how many
  were not read, and a table by section (the first part of the path): `blog 2 read of 140 known`. It says how
  far "not detected" can be trusted. `stopped` says why the crawl ended early: `page_limit`, or `blocked`.
- **`--from-sitemap`** takes part of the pages from the sitemap (robots.txt `Sitemap:` lines on the same site,
  else `/sitemap.xml`; an index is followed for two more files, three requests at most; robots.txt honoured).
  The sample is spread over the sections, largest first, and inside a section over the list, not its first
  entries; it alternates with the pages the link scoring chose. Needs `--depth 1` or more.
- **`--languages`** reads the first page's other language versions (`hreflang`, same site only, `--languages-max`,
  default 10; they count in `--max-pages`) and compares them with it: technologies only there, technologies missing,
  and whether the analytics identifiers differ.
- **Problems.** Pages that answered 4xx or 5xx (with a page that links to them) and redirect chains of two or
  more hops. Only pages the crawl fetched can be reported: it does not check links it did not follow.
- **Review of the pages read.** Of the 2xx HTML pages: without title, titles and descriptions shared with another
  page, without or with several `h1`, `noindex`, canonical pointing elsewhere, images without alt, http resources
  on https, `target=_blank` without noopener, password forms, and for each security header on how many pages it is
  set (below the number of pages: set on some and not on others). Facts about the pages read, not a verdict on the site.
- **Politeness.** A 429 or 503 doubles the pause (up to the cap, and `Retry-After` is honoured), and it shrinks when
  the site recovers; three answers of 403 or 429 in a row stop the crawl with a `crawl_blocked` warning.
- **Revalidation.** With `--cache-dir`, a cached page older than `--max-age` that has an `ETag` or `Last-Modified` is
  asked again with `If-None-Match` or `If-Modified-Since`; on 304 the cached body is used (`pages[].revalidated`) and no
  body travels. `owfscan diff` then shows what changed between two scans. `batch run` keeps to home pages and does not
  take these flags.

## Active probes (`--active`)

Some rules need the answer to a request to a fixed path of the site: `/robots.txt`,
`/admin`, an API index (2236 rules on 305 paths in the registry, all `GET`). They are
imported as drafts with a pending safety review and, by default, **never sent**
(`probe disabled` in the coverage). Two things are needed to send one, and both are
deliberate:

1. **A reviewer approves the path**, once, in the registry:
   ```sh
   owf probe list --limit 30          # paths, how many rules need each, which technologies
   owf probe review /robots.txt /sitemap.xml /favicon.ico --decision approved --note "static files, read-only"
   ```
   The review is per path (rules that share a path share one request). Approving makes every
   rule on the path active and records the note and the time; the decision survives refreshes
   and travels in the export (`reviewed_at`, `review_note`). Approve a request you are willing
   to have sent to **any** site anyone scans with this registry. Never approve a path that
   changes state, even if it is a `GET`. Paths that are not absolute, that name another host
   (`//host`), contain a URL, a control character or a space are refused; only `GET` can be
   approved.
2. **The scan asks for it**: `owfscan scan <url> --registry ... --active`.

What the scanner then does, and no more (`internal/scan/scanner/active.go`):

- only approved probes, only `GET`, only on the host that was scanned;
- `robots.txt` is read first and a disallowed path is not requested (no option overrides
  this); if `robots.txt` cannot be read because of a server error, nothing is sent;
- a pause before each request (`--delay`) and at most `--active-max` requests (default 30),
  the ones shared by most rules first; the rest are counted as `not sent`;
- the same guard against non-public addresses; an answer that comes from another registrable
  domain (a redirect away) is thrown away;
- the result has an `active` section (approved, sent, failed, not sent, disallowed, refused)
  and the coverage says `probe not approved` for the rules whose path nobody approved, apart
  from `probe disabled` when `--active` is off.

**I have not approved any probe in your registry.** Which requests are acceptable is a
safety decision for the reviewer. On a copy of it, approving only `/robots.txt`,
`/sitemap.xml` and `/favicon.ico` (444 rules) and scanning `mr70.eu` with `--active` sent 3
requests, evaluated 443 more rules and found no new technology (a Hugo site), which is what I
expected.

## Technologies that matched but are not reported

The registry carries relationships between technologies, from its sources, and the scanner
applies two of them to what it found (`internal/scan/engine/resolve.go`). Whatever it holds
back is listed in `suppressed` (and printed as `NOT REPORTED`), with the reason and the
technologies responsible: nothing is dropped silently.

- **`excludes`.** If A excludes B and A was found, B is not reported. When two exclude each
  other (Lodash and Underscore.js both define `_`), the one with the higher confidence
  stays; with equal confidence both stay and a warning says so.
- **`requires`.** A technology is reported only if one of the technologies it requires was
  found (or is implied by one that was); a category requirement is met by another found
  technology in that category. With several required technologies, **one** is enough: I did
  not find a source that says whether Wappalyzer means "one" or "all", and "one" holds back
  less.
- **`implies`** is used for that check, and also gives the `implied` list below.

I could not read Wappalyzer's own JavaScript for these rules (its source was not at the
addresses I tried), and the two `wappalyzergo` files I read say nothing about `excludes` or
`requires`. So the semantics above are the ones of the Wappalyzer data-format description as
I know it, not checked against an engine, and the relationships are only as good as the
sources that wrote them.

### Implied technologies (`implied`)

The registry also says which technologies follow from others (WordPress implies PHP and
MySQL). Starting from the technologies that are reported, the scanner follows `implies`
through the ones it reaches and lists those no rule matched in `implied` (printed as
`IMPLIED`). They are **not detections**: there is no evidence of their own, only the technologies
that imply them (`implied_by`), and they are kept apart from `technologies` so a consumer
cannot mistake one for the other.

- Confidence is at most that of what implies it, and is lowered by the relationship's own
  confidence when the source gave one (Wappalyzer's `\;confidence:N`). With several implying
  technologies the best one counts.
- A technology that was found is not also implied; one that a found technology excludes is not
  implied; a deprecated one is not implied; a technology held back (excluded or missing a
  requirement) implies nothing.
- The chain is followed transitively, and a cycle is harmless (it can make A "implied by" B
  when B is itself implied by A: the list says what the registry says).

On `pirelli.com` (with `--browser`) the only implied technology is Amazon Web Services, from
Amazon CloudFront.

On `pirelli.com` with `--browser`, `Underscore.js` (reported before with Lodash's version
3.8.0 and confidence 0.00) is now `excluded by Lodash`.

## Friend domains (`--friends`, `owfscan friends`)

A **friend** is a domain that the target's home page links to and whose own home page
links back to the target's registrable domain. `owfscan friends <url>` prints them;
`owfscan scan <url> --friends` adds them to the result (`friends`, in the schema). It says
what two home pages link to and nothing more: not that the sites are related, owned by
the same people, or that the link is a recommendation.

How it is decided:

- **Candidates.** The external domains linked by ordinary links (`<a>`) on the home page
  that was asked for (not the pages a `--depth` crawl added). Social platforms are left out
  (their home pages link to everything), and so are links from scripts, images and
  stylesheets. Ordered by number of links, then by name.
- **The check.** The candidate's home page (`/` on the host that was linked) is fetched
  and its `<a>` links are read; one pointing to the target's registrable domain (any
  subdomain) makes it a friend. The links found are listed as `links_back`.
- **Statuses.** `friend`, `not_friend` (page read, no link back), `not_allowed` (its
  robots.txt disallows `/`, or could not be read because of a server error),
  `unreachable` (no answer, not a page, or an error status), `not_checked` (over the limit).

What it costs, because it contacts sites you did not name:

- one request for `robots.txt` and one for the home page per candidate;
- `robots.txt` is **always** honoured here; `--ignore-robots` does not apply;
- `--delay` (default 500 ms) before each request, `--friends-max` (default 20) sites at
  most; the rest are listed as `not_checked` so nothing is hidden;
- the same guard against non-public addresses as everywhere.

On `mr70.eu` (my own site) it found 2 candidates (creativecommons.org, fosstodon.org),
neither linking back: 0 friends. That is the honest result, not a sample of a busy site.

## HTML report (`owfscan report`, `scan --html`)

```sh
owfscan scan example.com --registry registry.json --depth 1 --friends --related --json > example.json
owfscan report example.json -o example.html      # or: owfscan scan ... --html example.html
```

One self-contained page: the numbers at a glance, the stack by category (a ring chart, cards with
the confidence bar, the health badge and the matching rules as evidence), implied and not-reported
technologies, the infrastructure (addresses, DNS, certificate with days left, which browser-facing
headers the first response carried), profiles, contacts and linked sites, a graph of friend and
related domains, and a section **"What was not seen"** with the share of rules that could be
applied and why the rest could not. The bar on a card is the confidence of the best rule, not a
probability, and there is no overall score: most rules have no tests, so a grade would claim
more than is known. The security-headers block lists what was sent; it is not an assessment.

The page has no script and a Content-Security-Policy that forbids loading anything, uses system
fonts and follows the light or dark setting of the system; it prints. It is made from the result
alone (nothing is fetched) and does not read the clock, so the same result gives the same bytes.
Everything that comes from the site is escaped and only http(s) links are written. `--title` sets
the heading. The registry's redistribution notice is shown on top when there is one.

## What is left out of the output

- **The page body** is never part of a `scan` result, and `observe` leaves it out unless you
  give `--html`.
- **Headers that change on every call** (`date`, `age`, `etag`, `set-cookie`, request ids,
  cache state, caller addresses, ...) are left out of `page.headers`, and the page then says
  `headers_filtered: true`. The list is `output.drop_headers` in the configuration file; a name
  or a prefix ending in `*` (`x-envoy-*`), lower case; `--all-headers` keeps everything and an
  empty list turns the filter off. **The rules still see every header**: a rule on `x-amz-cf-id`
  or `via` keeps matching. What the output does not repeat is the value: the `matched` of such
  evidence is empty. In `observe`, when `set-cookie` is on the list, the cookie names stay (rules
  look for them) and their values and the raw `Set-Cookie` lines go.
- **Why.** Two calls to the same site seconds apart should give the same result. Measured by
  scanning mr70.eu, pirelli.com, michelin.com and wikipedia.com three times each, one second
  apart: before the filter `date`, `age`, `set-cookie`, `via`, `server-timing`, `x-amz-cf-id`,
  `x-azure-ref`, `x-cache`, `x-nf-request-id`, `x-request-id` changed (and `x-client-ip`
  carried the caller's address), and their values also appeared in the `matched` of the
  technologies they identified. After it, everything except `scanned_at` and `duration_ms`
  is identical on mr70.eu, pirelli.com and wikipedia.com. On michelin.com `pages[0].bytes`
  still varies by a few bytes: the page body itself changes.
- The default list holds the headers seen changing plus the usual members of the same families
  (request ids, cache state, validators such as `etag`, `last-modified`); the second group was
  added in advance, not measured. If a header you need is dropped, take it off the list.
- For a validation case made from `observe`, give `--html --all-headers`: the rules read both.

## Configuration file (`owfscan config`)

The limits and lists that owfscan uses (timeouts, the most pages, friends, related domains
and probes, the browser's limits, the TLDs to try) can be changed in a TOML file instead of
on every command line.

```sh
owfscan config init            # writes ~/.config/owf/owfscan.toml with every default, commented
owfscan config init -o my.toml # or elsewhere; --force overwrites, --stdout only prints
owfscan config show            # the values in force, and the file they come from
owfscan config show --ceilings # also the largest value each one may have
owfscan config path
```

- **Where.** `--config FILE`, else `OWFSCAN_CONFIG`, else `$XDG_CONFIG_HOME/owf/owfscan.toml`,
  else `$HOME/.config/owf/owfscan.toml` (also on macOS). No file: the built-in values, which are
  what `config init` writes.
- **Order.** A flag beats the file, the file beats the built-in value. The flag defaults shown by
  `--help` are the ones of the file. Of the two environment variables that already existed,
  `OWFSCAN_CACHE` and `OWFSCAN_CHROME` beat the file too.
- **Sections.** `[fetch]` (timeout, max_body_bytes, max_redirects, max_age, cache_dir,
  user_agent), `[crawl]` (max_pages, delay, max_delay), `[friends]` (max), `[related]` (max,
  tlds), `[active]` (max, max_body_bytes), `[browser]` (timeout, settle, max_requests,
  chrome_path), `[result]` (max_evidence), `[output]` (drop_headers), `[bot]` and `[bot.filter]` (the
  crawler, see [bot.md](bot.md)). Durations are text: `"500ms"`, `"20s"`, `"24h"`.
  A list in the file replaces the default list (`related.tlds`); a key left out keeps its default.
- **Strict.** A key or section that does not exist is an error (it is probably a typo), every
  value has a range and a ceiling, all problems are reported together, and a file that exists but
  is wrong stops every command except `config` (so you can fix it); it is never ignored silently.
  The ceilings catch typos such as ten million pages; they are not a policy, and `crawl.delay`
  cannot go below 100 ms.
- **What the file cannot do.** It does not turn on `--browser`, `--friends`, `--related`,
  `--active` or `--related-tlds`, and it cannot lift the guards `--allow-private`, `--insecure`
  or `--ignore-robots`: a file copied from somewhere else must not change whom a run contacts.
  `related.tlds` is only the list that `--related-tlds` uses.

## Loading the registry

`scan` checks the export against its schema and manifest before use. For a registry of
22000 rules that costs about 0.5 s, so after a file has passed, a stamp named by the
SHA-256 of its **bytes** is stored in the user cache directory (`owfscan/verified`, or
`--verify-cache DIR`; `--verify-cache off` always verifies). Any other content, one
changed byte included, has no stamp and is verified in full. On a real export (45 MB,
22178 rules) a scan of one page went from 0.87 s to 0.33 s, measured on one machine
without DNS or favicon. Delete the directory to start over.

## What is not there yet

- **JavaScript.** Nothing is executed. Links, handles and widgets added by scripts
  are not seen; neither are the technologies that only show in JavaScript variables
  (about a quarter of the registry's rules).
- Active probes and a browser.
- DNS `SOA` records (the standard library cannot ask for them), HTTP/2 and HTTP/3
  details.

## Troubleshooting

| Message | Cause |
|---|---|
| `address not allowed: … is not a public address` | the host (or a redirect) resolves to a private or local address; use `--allow-private` only for your own network |
| `x509: certificate signed by unknown authority` | the site's certificate is not trusted; `--insecure` accepts it (the certificate is still recorded) |
| `stopped after 10 redirects` | a redirect loop |
| `registry: verify: content hash is …` | the export was edited or damaged; write it again with `owf export` |
| `registry: verify: the document has no manifest` | the export was written by an older `owf` (schema before 0.2.0) |
| `--registry is required` | `scan` needs an export; set `--registry` or `OWFSCAN_REGISTRY` |
| few or no technologies | the page may show little without JavaScript; check `coverage.skipped` and the registry you exported |
| `https_unavailable` warning | the bare host did not answer over https and was fetched over http |
| `body_truncated` warning | the page is larger than 5 MiB and was cut |
| `invalid_jsonld` warning | a JSON-LD block on the page is not valid JSON (the rest is still read) |
| no social profile found | the page may add them with JavaScript, or publish them on another page |

## For contributors

Layout:

```
cmd/owfscan/             the CLI
scan/                    public result types
scan/client/             public Go API: Scan and its parts (the CLI uses only this)
internal/scan/web/       links, domains, social profiles, contacts (pure, from HTML)
internal/scan/fetch/     guarded HTTP fetch, redirects, limits, disk cache
internal/scan/observe/   page -> observation (favicon hashes, DNS, TLS)
schemas/scan-result.schema.json    contract of the result
```

**Rules and the engine.** `internal/scan/engine` applies the registry (built once,
reusable); `internal/scan/scanner` runs a whole scan; `internal/scan/scantest` builds an
export and a local site from the source fixtures for tests. The rules are evaluated by
`internal/matcher` (`Prepare` readies an observation once for many rules; `Outcome.Value`
is what matched). Header names in the observation keep the case the server sent, because
rules on the raw header block (`Server: …`) are case-sensitive.

**Add or fix a social platform.** Edit `internal/scan/web/platforms.json`. A platform
has `hosts` and `rules`; a rule has a `kind`, a `path` regular expression with one
capture group for the handle (or a `query` parameter instead), a canonical `url`
template with `{h}` for the handle, and optionally `reserved` names that are never
handles (`features`, `intent`, …), `keep_case`, `prefix`, and `hosts` to restrict
the rule. Rules form an allow-list of profile shapes: prefer a narrow pattern. Then
add the URL to the positive table of `internal/scan/web/social_test.go` and, for
every share/intent/post URL you can think of, to `TestParseProfileRejects`.
RE2 syntax only.

**Test.** `go test ./internal/scan/... ./cmd/owfscan` needs no network: pages come
from local `httptest` servers and DNS from a fake resolver. A live check is manual
(`owfscan observe <your domain>`); never make a test depend on a third-party site.
`make check` runs everything.

## Using the scanner from Go

`github.com/matteoredaelli/open-web-fingerprints/scan/client` is the scanner as a library.
`owfscan` itself uses only this package to scan, so the two cannot drift apart. The guards
are the same: only `GET`, non-public addresses refused (also after redirects) unless
`Options.AllowPrivate`, robots.txt honoured when links or other sites are followed, probes
only if approved and asked for (`Options.Active`). Scan only sites you are allowed to scan.

```go
reg, err := client.LoadRegistry("registry.json") // verified against its manifest
if err != nil { ... }
res, err := client.Scan(ctx, reg, client.Options{DNS: true, Depth: 1}, "https://example.org")
if err != nil { ... }
if err := client.Validate(res); err != nil { ... } // optional: the result against its schema
for _, t := range res.Technologies {
	fmt.Println(t.Name, t.Version)
}
```

- `Registry` is read-only after loading and can be shared by concurrent scans. Load it once.
  `LoadRegistryCached` skips re-verification of a file already verified (as `--verify-cache`),
  `ParseRegistry` takes bytes, `Registry.Ref()` gives hash, sources and the export's notice.
- `Options` has the same meaning as the flags: the zero value reads one page with the default
  limits and no DNS, crawling, probing or browser. Zero limits mean the defaults. Unlike the
  command, the library does not read the configuration file: you give every value.
- The parts of a scan are available alone, with the same options: `Extract` (saved HTML, no
  network), `ReadSite` (`links`, `social`), `Observe`, `Friends`, `Related`. `RenderReport`
  writes the HTML page of a result (`owfscan report`).
- `Scan` returns a `*scan.Result`: the types of package `scan`, the contract of
  `schemas/scan-result.schema.json`. `Extraction`, `Observed` and `Observation` are aliases of
  internal types, named here so you can use them; `Observation` is also the input of a
  validation case (`schemas/validation-cases.schema.json`).
- A runnable example is `ExampleScan` in `scan/client/client_test.go`.
- The API is a draft, like the formats (0.x): no tagged release yet.

## Domain signals and generic signals

- **`domain_signals`** in the result lists technologies seen only in the domain's DNS records (a TXT record
  that verifies an account with Atlassian, DocuSign or Anthropic, an MX of a mail provider). They say which
  services the organization uses, not how the site is built, so they are not in `technologies`. The text output
  prints them on one line. Results made before this field existed have them among the technologies; `owfscan
  stats` handles both.
- **`generic: true`** on a technology is the registry's mark (set by a reviewer with `owf technology set <slug>
  --generic`, undone with `--clear-generic`; refreshes keep it): the rules detect a signal that says little about
  the stack (a cart link, a generator meta tag, a form field). A scan still reports it, marked. `owfscan stats`
  leaves generic technologies out unless you pass `--include-generic` (`excluded_generic` in the filters says
  so). `--exclude` still works for names.

## Scanning a list of sites (`owfscan batch`)

`owfscan batch run <list>` scans the **home page** of each site of a list and keeps the full results in a SQLite
file (`--db`, default `batch.db`). The list has one domain per line or `rank,domain` (the Tranco format); blank
lines and `#` comments are ignored. A site is tried as `https://domain` and, if the name does not exist, as
`https://www.domain`. Sites are scanned in rank order.

```
owfscan batch run top1000.txt --db batch.db --registry registry.json --depth 1 --max-pages 5
owfscan batch status --db batch.db
owfscan stats --db batch.db --html stats.html
```

- It is `scan` without extras: `--depth` is 0 (home only) or 1 (also internal pages linked from it, robots.txt
  honoured, `--max-pages` at most 10); no `--friends`, `--related`, `--active` or `--browser`; headers that
  change on every call are left out.
- Politeness: `--rate` is the most scans started per second (default 2, at most 20), `--workers` the most at once
  (default 4, at most 32), `--timeout` the time given to one site. Scan only what you may scan.
- Resumable: Ctrl-C stops the run; running the same command again scans only the sites not done. `--retry-failed`
  tries the failed ones again; `--limit N` stops after N sites in this run.
- `batch status` shows progress and the reasons of failures (for example `no such host`).
- The file holds full results, personal contact details found on the pages included: keep it private. Publish
  only aggregates (`owfscan stats`, see below).
- `make tranco TOP=1000 DEPTH=1` downloads the Tranco list, runs the batch and writes the statistics.

## Statistics page

`owfscan stats --bot bot.db` reads a crawl (`owfscan bot run`) instead of a batch; `--db` and `--bot`
cannot be given together. The counts: `listed` is every domain of the crawl, including the blocked
ones; `scanned` is the domains with a result; `failed` the last attempt failed; `pending` the ones
waiting (a leased domain counts as pending). Blocked domains are in `listed` only, so they are no
denominator. A crawl keeps only the last result of each domain, so the figures are of that last scan.

`owfscan stats --db batch.db --html stats.html` also writes a static summary page of the aggregates
(`internal/scan/statspage`): categories, technologies, domain signals apart, pairs, headers, certificates, notes of
reading. No script, nothing loaded, values escaped, same input gives the same bytes. `make stats-page` does it.

## Building a site (`owfscan site build`)

```sh
owfscan site build --bot bot.db -o public              # aggregates and lists of domains
owfscan site build --bot bot.db -o public --sites      # also one report page per site
```

It reads the stored results once (no request is sent) and writes plain HTML into `--out`
(`internal/scan/sitegen`): no script, nothing loaded from the network, values escaped, and the same
input gives the same bytes. Open `public/index.html`, or serve the directory with any static server.

| Path | Content |
|---|---|
| `index.html` | numbers, the most used technologies, links to every section |
| `stats.html` | the page of `owfscan stats --html` |
| `technologies/` | ranked list; `az/<letter>/` the same by first letter; `<slug>/` one page per technology: categories, versions seen, the sites that use it |
| `categories/` | all categories; `<category>/` its technologies |
| `sites/` | the sites by first letter of the domain (`a/` ... `z/`, `0-9/`, `other/`), with status, language and main technologies |
| `tld/` | the sites by top-level domain (last label), one list each |
| `sites/<letter>/<domain>.html` | the report of one site (only with `--sites`) |
| `method.html` | how the data was collected, its limits, the registry notice, the counts |

Lists longer than `--page-size` (200) continue on `page-2.html`, `page-3.html`... of the same
directory. A technology gets a page when `--min-sites` sites (default 3) show it; the others are
counted on the method page. Generic signals are left out, as in the statistics. `--exclude` and
`--lifecycle` act on the statistics page as they do in `owfscan stats`.

`--out` must be empty, missing, or made by an earlier build (it holds a `.owf-site` file): its
generated files are then replaced, so a page of a site that left the crawl does not stay. Any other
directory is refused.

Without `--sites` the lists name the domains and the technologies found, but no page shows a single
site. With `--sites` every site gets its report: what the site published about itself, collected
without being asked. `docs/site-plan.md` keeps that unpublished until the legal review. The notice of
the registry export ("internal use only" for an unreviewed one) is on every page: do not publish a site
built from an unreviewed export.

### Families

The statistics also group technologies by `families`: CMS and publishing, E-commerce and payments, Frameworks
and languages, Libraries/fonts/media, CDN/hosting/caching, Web servers and proxies, Analytics/tags/advertising,
Marketing/support/business tools, Security/privacy/certificates, Standards and page signals, Other. The registry's categories overlap (Next.js is a
JavaScript framework, a static site generator and a web server), so each technology gets **one** family: the first
in that order that one of its categories maps to (`internal/scan/stats/families.go`). A few names (HTML5, HSTS,
Open Graph, HTTP/3, Cart Functionality, ...) are page features or headers rather than products and always go to "Standards and page
signals". A family's figure is the share of sites with at least one technology of it. It is a reading aid, not a
taxonomy: a technology without categories (many WhatWeb rules) lands in Other.

### Providers

`site build` also writes `providers/index.html`: how many sites show a signal of each cloud or hosting platform
(Amazon Web Services, Microsoft Azure, Google Cloud, Vercel, Netlify, and a few others; the list is in
`internal/scan/providers`). A site counts once per platform. The list leaves out CDNs and reverse proxies that
sit in front of any origin (Cloudflare's CDN, Fastly, Akamai), because they do not say where the application runs.

A technology counts for its platform only through an observation that says something about the origin. These do not
count: a DNS record (NS or CNAME), a Content-Security-Policy header (it names the hosts a page may load files from),
a `Via` or `X-Cache` header (a cache in front of the origin), and a `Server` header of a CDN technology. A
technology with no recorded evidence counts. On a batch of 617 sites (505 reached), 191 showed a platform signal
(37.8%). Amazon Web Services went from 154 to 124 sites once the weak signals were left out.

## CPE names, SBOM and other formats

Each technology of a result carries `cpe`: the registry's CPE 2.3 names (about 830 of 13,800 technologies
have one) with the version field set to the detected version, or `*` when there is none or when it holds
characters a CPE value cannot carry. They are identifiers: give them to a tool that knows vulnerabilities,
or use `--vulns` (next section). The scanner never tests a site for a flaw (exploit and CVE templates are out of scope, see AGENTS.md).

### Advisories (`--vulns`)

```
owf vuln build --registry registry.json --nvd ~/feeds/nvd --kev ~/feeds/known_exploited_vulnerabilities.json \
    --include-unreviewed -o vulnerabilities.json
owfscan scan https://example.org --registry registry.json --vulns vulnerabilities.json
```

You download the feeds; the project ships none. `--nvd` is a directory of NVD CVE API 2.0 files (`.json`, `.json.gz`: API pages
or the yearly feed files). `build` keeps the CVEs of the CPE `vendor:product` pairs of the registry and writes `vulnerabilities.json`
(schema `vulnerabilities`, draft). `scan` and `batch run` then give each technology with a version that the file knows an
`advisories` block: `listed` (the CVEs that name the version as affected, with `fixed_in` when the feed says one, the feed's own CVSS
assessments each with its source, and `known_exploited` from CISA KEV) and `unclear` (CVEs of the product that could not be judged: the version is too short, "8.2" against "fixed in 8.2.5", or a bound has another form, "2023-10-10"). An empty `listed` means the file was consulted and none names the version.

What it does not do: it does not say that the site is vulnerable (the version can be wrong, distributions backport fixes, banners are
edited, a configuration can make a CVE not apply: the result carries this notice). A technology without a version, or with a version
that is not a plain dotted number (`1.0.2k`), is not judged. An advisory that the feed lists only together with other components
(an AND of configurations) is marked `conditional`. The project picks no severity and gives no grade to the site (a priority index with a fixed, documented formula is allowed by `AGENTS.md`, none exists yet); when a CVE has several
assessments all are shown. Where it shows up:
- `owfscan report` and `scan --html`: a badge on each technology card (`3 advisories, 1 in KEV`, or `no listed advisory`) and, in
  "Worth a look", one line for each technology with a listed advisory (a KEV listing is marked as needing attention). The badge's
  title repeats that it is not a verdict.
- `owfscan stats`: a block `advisories` (also in the text and HTML output) made from the advisories stored in the results of a
  `batch run --vulns`: the sites with a covered version, those with a listed advisory and with one in KEV, a count per technology,
  and the CVEs on most sites. A CVE or a technology is named only when at least `--min-sites` sites have it; no site is named.
  `stats` does not look anything up: scan with `--vulns` first.
- `owfscan mcp --vulns FILE`: each technology of the `scan_site` summary gets `advisories` (counts, the first ten IDs, the highest
  feed CVSS). The IDs and scores come from the feeds, not from the site.
- The CSV and JSONL exports and the SBOM (see above). SARIF does not carry advisories.
Not done: a diff of the advisories of two scans.

- `owfscan sbom result.json` writes a CycloneDX 1.5 document: one component per technology with supplier,
  version, CPE and the confidence and sources as properties. Generic signals are left out unless `--generic`.
  It lists what the scan saw from outside; it is not a complete inventory.
  When the result has advisories (`--vulns`), the document also has `vulnerabilities`: one entry per CVE with the components it
  affects (`affects`, with the detected version as `affected`), the feed's own ratings each with its source (`ratings[].source`,
  score, vector, CVSS method; the severity label only when the feed gave one) and the properties `owf:known_exploited` and
  `owf:fixed_in`. CVSS 4.0 has no method name in CycloneDX 1.5, so it is written as `other` with its vector. The result's notice
  (an advisory is not a verdict) is in `metadata.properties`. Checked against the CycloneDX 1.5 JSON schema.
- `owfscan export result.json --format csv|sarif` and `owfscan batch export --format csv|jsonl|sarif`. The CSV
  has a row per technology (domain, status, technology, version, CPE, categories, confidence, sources,
  support status). SARIF has the findings of `--checks` (weak headers at level `warning`, missing ones at
  `note`), cookies with issues, `http://` that does not lead to https, and release lines past their end of
  life (`--lifecycle`). They are observations with the usual recommendation, not vulnerabilities, and the
  files carry text that sites wrote: CSV cells that begin with `=`, `+`, `-` or `@` get an apostrophe, but
  treat the files as untrusted data.

### Choosing what an export keeps

`export` and `batch export` take the same options (a batch export also `--http-status`). Conditions combine with AND:

| Option | Keeps |
|---|---|
| `--tech NAME`, `--category C` | technologies by name or slug, or by category (repeatable, case ignored) |
| `--has-version`, `--min-confidence F`, `--min-health H` | technologies with a version, at least that confidence, a rule at least that healthy |
| `--lifecycle-status S` | release line `supported`, `security_only` or `eol` (needs `--lifecycle` at scan time) |
| `--with-advisories`, `--kev`, `--min-cvss N` | technologies with a listed advisory, one in CISA KEV, one whose feed base score is at least N (needs `--vulns`) |
| `--http-status N` | sites whose first page answered N (batch only) |

In CSV the rows are the technologies that pass. In `jsonl` and `sarif` a site is kept when at least one of its technologies passes, and
its result is written whole. `--fields a,b,c` picks the CSV columns: the default ones, and `advisories`, `advisories_unclear`,
`known_exploited`, `max_cvss` (the highest base score of any assessment the feeds carry), `advisory_ids` and `pages`. The advisory columns are
empty when the file did not cover the technology; `0` means it was consulted and no advisory names the version.
`--sort domain|technology|cvss|kev` orders the rows (`kev`: most CVEs in CISA KEV first, then highest feed CVSS; rows without
advisories last). These are orderings by values that are in the columns. They say where to look first, not how secure a site is.

```
owfscan batch export --db batch.db --kev --sort kev --fields domain,technology,version,known_exploited,max_cvss,advisory_ids
```

## Body hashes

Every page has `body_hash`: `sha256` of the body as received (after decompression) and `simhash`, a 64-bit
hash of its words in sequences of three (16 hex digits). Equal `sha256` means identical pages; the number
of differing bits between two `simhash` values is small for similar pages (0 for the same words, a few for
near copies, around 32 for unrelated pages). Both come from the page already fetched. With `--browser` the
first page's hash is that of the document after scripts ran, so it is not comparable with one made without.

## TLS fingerprint (`--jarm`)

`--jarm` (on `scan` and `batch run`) adds `host.tls.jarm`: the JARM hash of the server's TLS stack. Ten
TLS ClientHello messages that differ in version, cipher order, ALPN and extensions are sent, the
ServerHello of each is read and the answers are hashed. The handshakes are never completed and no HTTP
request follows. The code is a port of the reference implementation (Salesforce, BSD 3-Clause), and on
`mr70.eu` it gives the same hash and the same ten answers as `jarm.py` 1.0. The probes go to the first
address the scan resolved, through the same address guard as the page fetches, one after the other, with
`--delay` between them; a server that does not answer in 7 s gives 62 zeros. The same hash on two hosts
says that they set up TLS alike, which a shared CDN or load balancer does too: it is a clue to look at,
not an identity.

## Using the scanner from an AI assistant (`owfscan mcp`)

`owfscan mcp --registry registry.json` speaks the Model Context Protocol on the standard input and output
(newline-delimited JSON-RPC). It has one tool, `scan_site(url, checks?, format?)`: the same scan as
`owfscan scan` with no options (one page, GET only, robots.txt honoured, private addresses refused, no browser,
no probes), returned as a summary (technologies with version, CPE and support status, weak or missing headers,
warning codes), as CycloneDX (`sbom`) or as SARIF. The assistant chooses which sites to scan, so run it only
where that is acceptable. Text that the sites wrote (titles, evidence) is not returned, because a model could
read it as an instruction; version strings are, cut to 40 characters, and the summary says they are untrusted.
A client configuration looks like `{"command": "owfscan", "args": ["mcp", "--registry", "/path/registry.json"]}`.
