# cdncheck fixtures

`snapshot/sources_data.json` is an **excerpt** of `sources_data.json` from
https://github.com/projectdiscovery/cdncheck at revision
`3f0345385f2272ec34a6a75ef306a60161795593`. The `common` group (the domains of
CNAME targets, which is the only part the extractor reads) is the real one, in
full. In the `cdn`, `waf` and `cloud` groups every provider keeps only its first
two IP ranges, so that the file is about 5 KB instead of 2.5 MB; the real file
has about 125000 ranges.

cdncheck is under the MIT License, Copyright (c) 2021 ProjectDiscovery, Inc.
(`LICENSE`). The copyright notice and license text must be kept when
redistributing these files.

Do not use this file to infer upstream coverage.
