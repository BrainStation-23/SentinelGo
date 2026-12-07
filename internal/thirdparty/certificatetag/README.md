# certificatetag

Vendored from Google Omaha's `certificate_tag` tool:
https://github.com/google/omaha/tree/main/common/certificate_tag
(`certificate_tag.go` at commit c84e1b3ce4cb2ecb87b02d7007b29ff8be112ca2),
Apache License 2.0 (`LICENSE`), Copyright 2015 Google Inc.

It reads and writes "superfluous certificate" tags: a dummy certificate added
to the PKCS#7 SignedData of an Authenticode signature, carrying data in an
extension (OID 1.3.6.1.4.1.11129.2.1.9999). The signature doesn't cover it, so
a signed MSI or exe can be personalised per download without re-signing. The
agent reads the console's enrollment tag this way (#612).

Changes from upstream, all in `certificate_tag.go`:

- `package main` became `package certificatetag`;
- the command-line flags and `main()` were removed, with the imports only they
  used (`flag`, `io/ioutil`, `encoding/hex`, `os`, `strings`);
- `gofmt -s` (comment indentation only), which CI checks on every file.
- malformed input is an error, not a panic, an endless loop or a runaway
  allocation (#623 review): the MSI parser checks every sector, FAT index and
  directory entry against the file, bounds the DIFAT count and stream sizes by
  the file's size, and stops a directory chain that repeats; `lengthAsn1`
  checks its input's length and reads up to four length bytes (upstream: two),
  so a SignedData of 64 KiB or more reads back. Each change is marked
  `SentinelGo:` in the code, and the file's header says it was modified.

`ReadTag` in `tag.go` also turns any panic left in the parser into an error.

`tag.go` is SentinelGo's, not upstream's: the exported entry points.

Its LICENSE is in THIRD_PARTY_NOTICES (`scripts/licenses`, `embeddedData`).

The directory is excluded from golangci-lint (`.golangci.yml`), gosec
(`ci.yml`) and SonarCloud (`sonar-project.properties`) so the copy can stay
as close to upstream as possible.
