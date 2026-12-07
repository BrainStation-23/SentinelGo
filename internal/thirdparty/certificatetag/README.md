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

`tag.go` is SentinelGo's, not upstream's: the exported entry points.

Its LICENSE is in THIRD_PARTY_NOTICES (`scripts/licenses`, `embeddedData`).

The directory is excluded from golangci-lint (`.golangci.yml`), gosec
(`ci.yml`) and SonarCloud (`sonar-project.properties`) so the copy can stay
as close to upstream as possible.
