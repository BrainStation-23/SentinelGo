# Releasing SentinelGo

Releases are cut from `main`, built and signed by GitHub Actions, and published
as GitHub Releases. Their release notes are the version's section of
[`CHANGELOG.md`](CHANGELOG.md).

## Versioning

SentinelGo follows [Semantic Versioning](https://semver.org). Tags look like
`v3.4.0`:

- **Major** (`v4.0.0`): a change that needs action from people running the
  agent or the backend, such as a config field removed or an RPC contract changed.
- **Minor** (`v3.4.0`): new collectors, task handlers, CLI flags or other features.
- **Patch** (`v3.3.1`): bug and security fixes only.

## Steps

Every merged PR has already added its entry as a fragment file in
[`changelog.d/`](changelog.d/README.md). Releasing folds those fragments into
the new version's section of `CHANGELOG.md` and deletes them.

### 1. Trigger the release

Run **Trigger Release** (Actions → Trigger Release → Run workflow) on `main`:

- **bump**: `patch`, `minor` or `major`, counted from the latest release; or
- **version**: an explicit version such as `v3.4.0`.
- **dry run**: tick it to see the release notes in the run summary without
  opening a PR. Useful before the real run.

The workflow folds the fragments in `changelog.d/` under `## [v3.4.0] - <today>`
(grouped as Added, Changed, Deprecated, Removed, Fixed, Security, each group in
file-name order), deletes them, leaves an empty `[Unreleased]` above it, and
opens a **Release v3.4.0** pull request from `release/v3.4.0` with auto-merge
turned on. It fails if there are no fragments or the version is already tagged.

### 2. The release PR merges

The PR runs the same required checks as any other change, then merges itself.
Before it does, you can push edits to the `release/v3.4.0` branch to polish the
notes. They are exactly what users will read, so make sure every vulnerability
fix is listed under **Security** with its CVE or GHSA ID if one is published.

If another PR merges first and the release PR falls behind `main`, run Trigger
Release again with the same version. It rebuilds the branch from the current
`main`, including the newly merged entries.

### 3. The tag is pushed

When the release PR merges, **Tag Release**
([`.github/workflows/tag-release.yml`](.github/workflows/tag-release.yml)) sees
that the newest version in `CHANGELOG.md` has no tag and pushes `v3.4.0`.
It then opens a `main` -> `dev` pull request with auto-merge on, so `dev` picks
up the `[v3.4.0]` section and drops the fragments it released. Let it merge
(with a merge commit) before the next `dev` -> `main` PR. Otherwise that PR
brings the released fragments back.

You can also cut a release by hand: run
`make changelog-release VERSION=v3.4.0` on a branch and merge it in a PR. Tag
Release tags it the same way.

Both workflows authenticate with the `RELEASE_PAT` secret, because branches,
PRs and tags created with `GITHUB_TOKEN` don't trigger other workflows. The
token needs **Contents** and **Pull requests** read and write access on this
repository.

### 4. What the release workflow does

The tag push runs [`.github/workflows/release.yml`](.github/workflows/release.yml):

1. Waits for the **CI passed** check on the tagged commit. The push to `main`
   that the tag came from runs CI on that exact commit, after its pull request
   already passed lint, security scans and tests on Linux, macOS and Windows.
   The release stops if CI didn't pass, so nothing is built from an untested
   commit.
2. Builds every target with `CGO_ENABLED=0` and the version injected via `-ldflags`,
   using the Go version from `go.mod`'s `toolchain` line.
3. Scans every built binary with `govulncheck -mode=binary`. Any reachable
   vulnerability, in the Go toolchain or a dependency, stops the release before
   anything is signed.
4. Code-signs the two macOS binaries if the `MACOS_CODESIGN_P12` secret is
   set, and notarizes them with Apple when that's a Developer ID certificate
   and the `APPLE_NOTARY_*` secrets are set (see
   [macOS code signing](#macos-code-signing)). Without them the binaries ship
   unsigned, as before.
5. Signs the binaries and installers with Ed25519 (`SENTINELGO_SIGNING_KEY`
   secret), writes `SHA256SUMS`, and generates `THIRD_PARTY_NOTICES.txt` and a
   CycloneDX SBOM per binary. These cover the code-signed macOS binaries.
   Then it builds the generic Windows MSI and the generic macOS package (see
   [macOS package](#macos-package)), signs them the same way and lists them in
   `sentinelgo-installers.json`.
6. Creates build provenance and SBOM attestations.
7. Publishes the GitHub Release with the `[v3.4.0]` changelog section as its
   description, plus all of the artifacts below.

The backend syncs release assets from GitHub Releases, and agents pick up the
new version through the updater, which verifies the checksum and signature
before replacing itself.

## Release assets

| Asset | Notes |
|---|---|
| `sentinelgo-{linux,darwin}-{amd64,arm64}`, `sentinelgo-windows-amd64.exe` | Agent binaries |
| `sentinelgo-darwin-{amd64,arm64}-app` | The full macOS binary signed inside `SentinelGo.app`'s frame, for self-updates on Macs that run from the bundle (#693). Only when `MACOS_PROVISIONING_PROFILE` is set |
| `*.sig` | Ed25519 signature for each binary and installer |
| `*.cdx.json` | CycloneDX SBOM for each binary |
| `SHA256SUMS` | Checksums for every binary and installer |
| `install.sh`, `install.command`, `install.bat`, `sentinelgo-install.desktop` | Installers. They verify the binary against `SHA256SUMS` before installing. |
| `sentinelgo-windows-amd64.msi` | Generic Windows MSI for MDM (#358) |
| `sentinelgo-darwin-universal.pkg` | Generic macOS package for MDM (#352) |
| `sentinelgo-readonly-windows-amd64.msi`, `sentinelgo-readonly-darwin-universal.pkg` | The same, from the read-only binaries, for third-party deployment (#550, Compliance-OS#1082) |
| `sentinelgo-installers.json` | Each MSI's ProductCode and each signed package's identifier, with their SHA-256, for the backend mirror. The top-level `msi` and `pkg` are the full build's; `flavors` lists every build's by name. |
| `THIRD_PARTY_NOTICES.txt` | Licenses of every linked dependency |
| `INSTALLATION.md` | Per-OS install guide |

## macOS code signing

MDM profiles that give the agent permissions on a Mac (Full Disk Access,
notifications) identify it by its code signature. An ad-hoc signature changes
with every build, so those profiles need a certificate signature that stays the
same across releases (#352).

The certificate is either our **Developer ID Application** certificate from
Apple (team `MG2L3YQ533`; how to get it is in #491) or one from an internal
CA whose root MDM installs on managed Macs. Only a Developer ID signature can
be notarized, and only it gets Apple's secure timestamp.

| Secret | Value |
|---|---|
| `MACOS_CODESIGN_P12` | Base64 of a `.p12` holding the code-signing certificate (extended key usage `codeSigning`), its private key and the CA certificates above it |
| `MACOS_CODESIGN_P12_PASSWORD` | The `.p12`'s password |
| `APPLE_NOTARY_KEY_P8` | Contents of the App Store Connect API team key (`AuthKey_….p8`, access *Developer*) |
| `APPLE_NOTARY_KEY_ID` | That key's Key ID |
| `APPLE_NOTARY_ISSUER_ID` | The Issuer ID shown above the team keys |

[`scripts/macos-notarize.sh`](scripts/macos-notarize.sh) then submits both
binaries to Apple with `notarytool` and waits up to 30 minutes. A bare binary
can't be stapled, so Gatekeeper looks the ticket up online by the binary's
code hash. Notarizing doesn't change the files. If Apple rejects them, the
script prints Apple's log and the release stops. If Apple doesn't answer in
time, the release goes out signed with a warning, and the same binaries can be
notarized afterwards (`xcrun notarytool submit` on the released files).
Without the `APPLE_NOTARY_*` secrets, or with an internal CA certificate,
notarization is skipped.

If `MACOS_CODESIGN_P12` is set, the sign job runs on a macOS runner and
[`scripts/macos-codesign.sh`](scripts/macos-codesign.sh) signs both macOS
binaries. It uses the identifier `com.brainstation-23.sentinelgo` (our App ID
in the Apple Developer account, #491) and the hardened runtime, and logs each
binary's designated requirement. If it isn't set, the
job runs on Linux, the release logs a warning, and the macOS binaries ship
unsigned. Either way the release goes out.

On the Mac, `install.sh`, `sentinelgo -install` and the updater keep a
certificate signature that still verifies. They sign a binary ad-hoc only when
it has no such signature, because an ad-hoc signature would replace it.

To make a certificate from an internal CA with OpenSSL (key and CA handling
are up to the CA's owner):

```bash
openssl req -new -newkey rsa:3072 -nodes -keyout codesign.key \
  -subj "/CN=SentinelGo Code Signing/O=BrainStation-23" -out codesign.csr
# Sign the CSR with the CA and these extensions:
#   keyUsage = critical, digitalSignature
#   extendedKeyUsage = critical, codeSigning
#   basicConstraints = critical, CA:FALSE
openssl pkcs12 -export -legacy -inkey codesign.key -in codesign.crt \
  -certfile ca-chain.pem -out codesign.p12
base64 < codesign.p12 | gh secret set MACOS_CODESIGN_P12
gh secret set MACOS_CODESIGN_P12_PASSWORD
```

`-legacy` (OpenSSL 3) writes encryption that macOS's `security import`
accepts. Keep the same certificate, or at least the same CA and subject, for
as long as profiles pin it. A new certificate changes the designated
requirement, and every profile built from the old one has to be rebuilt.

## macOS app bundle (Endpoint Security)

Endpoint Security is a restricted entitlement: macOS honours it only for a
program whose bundle embeds a provisioning profile that grants it, and kills a
bare binary signed with it. So the full macOS build runs from
`/opt/sentinelgo/SentinelGo.app` (#693). The read-only build stays bare.

| Secret | Value |
|---|---|
| `MACOS_PROVISIONING_PROFILE` | Base64 of the **Developer ID** provisioning profile for `com.brainstation-23.sentinelgo` with Endpoint Security, made with the certificate in `MACOS_CODESIGN_P12` (#491 step 6) |

With it (and `MACOS_CODESIGN_P12`), the sign job runs
[`scripts/macos-app.sh`](scripts/macos-app.sh). It:

- checks the profile: team `MG2L3YQ533`, the App ID, the Endpoint Security
  entitlement, any Mac, the signing certificate listed, not expired (a
  warning under 60 days);
- builds the bundle's **frame**: `Contents/Info.plist` from
  [`scripts/macos/Info.plist`](scripts/macos/Info.plist), the profile as
  `Contents/embedded.provisionprofile`, and the `_CodeSignature` that seals
  them. It has no per-release version, so it is the same in every release;
- signs each darwin binary inside its own copy of the frame with
  [`scripts/macos/sentinelgo.entitlements`](scripts/macos/sentinelgo.entitlements),
  the hardened runtime and a secure timestamp, and publishes it as
  `sentinelgo-darwin-<arch>-app` (Ed25519 signature, `SHA256SUMS`, SBOM and
  attestation like the other binaries);
- proves the swap model: the two separately signed frames are byte for byte
  the same, and one arch's binary verifies in the other's frame. That is what
  lets the updater replace only `Contents/MacOS/sentinelgo` on a Mac;
- builds the universal `SentinelGo.app` (the `lipo` of the two `-app`
  binaries) and starts it, which fails if macOS rejects the profile. It is
  notarized with the other binaries and goes into the full package.

The backend returns the `-app` binary to a Mac that runs from the bundle
(`get_latest_agent_release` with `p_package = 'app'`, Compliance-OS#1520).
Before installing it the updater checks it against a copy of the installed
frame, and takes the bare binary if it doesn't fit, so updates never stop.

Without the secret nothing changes: no `-app` assets, and the package installs
the bare layout.

**Renewing the profile** or editing `Info.plist` changes the frame. Macs keep
updating (with the bare binary, without Endpoint Security) until a new
package brings them the new frame. The profile's expiry is in the build log
and in each Mac's inventory (`mdm.agent.bundle`). The certificate in
`MACOS_CODESIGN_P12` expires on 2027-12-24; a new one needs a new profile
too.

## macOS package

MDM installs the agent on a Mac with `InstallEnterpriseApplication`
(Compliance-OS#555), which takes a **signed** distribution package. The
release's `pkg` job builds one for every Mac,
`sentinelgo-darwin-universal.pkg`, with
[`scripts/macos-pkg.sh`](scripts/macos-pkg.sh) on a macOS runner:

- one universal binary at `/opt/sentinelgo/sentinelgo`, made with `lipo`
  from the two code-signed darwin binaries (each slice keeps its signature);
  or, for the full build when the sign job built it, the app bundle at
  `/opt/sentinelgo/SentinelGo.app` (see above), installed where it is, never
  relocated. `sentinelgo -install` from the bundle removes the bare binary;
  from the bare binary (the read-only package, or `install.sh`) it removes
  the bundle;
- no `config.json`: the agent enrolls on first start from the MDM managed
  preferences `com.sentinelgo.agent` (#360);
- a preinstall that stops a running agent, and a postinstall that runs
  `sentinelgo -install`, the same code path as `install.sh`;
- package identifier `com.sentinelgo.agent`, which never changes (the backend
  uses it too).

| Secret | Value |
|---|---|
| `MACOS_INSTALLER_P12` | Base64 of a `.p12` holding the **Developer ID Installer** certificate and its private key (#491) |
| `MACOS_INSTALLER_P12_PASSWORD` | The `.p12`'s password |

With them the package is signed with `productsign`, and with the
`APPLE_NOTARY_*` secrets also notarized and stapled. Stapling changes the
package, so it happens before the Ed25519 signature and `SHA256SUMS`. Only a
signed package goes into `sentinelgo-installers.json`, since MDM can't install
anything else. Without the secrets the package is still published, unsigned,
for manual installs (Gatekeeper asks before opening it).

A release never goes out without the packages: if the job fails, nothing is
published until it passes (see
[If something goes wrong](#if-something-goes-wrong)). CI builds the package on every pull request, checks its contents and
installs it on the runner (`Build macOS package` in `ci.yml`).

## Building locally

```bash
make release VERSION=v3.4.0   # quality gate, cross-compile all targets, notices and SBOMs
make sign                     # needs SENTINELGO_SIGNING_KEY
```

Local builds are for testing only. Published releases always come from the
release workflow.

## Reproducing a release

Release binaries are reproducible: building the same tag with the same Go
version gives a bit-for-bit identical binary on any machine. Builds use
`-trimpath`, so no local file paths end up in the binary, and `CGO_ENABLED=0`,
so no system C toolchain is involved.

To check a published release yourself:

```bash
git clone https://github.com/BrainStation-23/SentinelGo.git
cd SentinelGo
git checkout vX.Y.Z
# Use the Go version from GO_VERSION in .github/workflows/release.yml
make all VERSION=vX.Y.Z

# Check your binaries against the published checksums
mkdir check && cp build/*/sentinelgo-* check/ && cd check
curl -sLO https://github.com/BrainStation-23/SentinelGo/releases/download/vX.Y.Z/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

Build from a fresh clone with no local changes: Go records whether the working
tree was modified, and that flag is part of the binary.

Every binary should report `OK`, except the macOS binaries of a release that
was code-signed in CI (#352): the signature is added after the build, so
those differ from a rebuild by their code signature. Releases up to and including v3.4.0 were
built before `-trimpath` was added; they embed the build machine's paths and
only reproduce on a GitHub Actions runner.

## If something goes wrong

- **Trigger Release says there is nothing to release.** `changelog.d/` has no
  fragments: nothing has changed since the last release that needs one, or PRs
  were merged with `skip-changelog`. Add fragments in a PR first.
- **Trigger Release says `main` already has the section.** The release PR
  merged but no tag was pushed. Check the Tag Release run, fix the cause (for
  example an expired `RELEASE_PAT`), then run **Tag Release** manually.
- **The release PR doesn't merge.** A required check failed or the branch fell
  behind `main`. Fix the check, or run Trigger Release again with the same version.
- **The govulncheck scan of the release binaries fails.** A Go or dependency
  version in the release has a known vulnerability the agent can reach. The
  public log shows only how many: build the release locally (`make all`) and
  run `govulncheck -mode=binary` on a binary to see which ones and the
  versions that fix them. Bump the `toolchain` line
  in `go.mod` or the dependency in a PR, delete the tag and run **Tag Release**
  again, or release the next patch version.
- **Verify CI passed fails.** CI on the tagged commit failed or never ran. If
  the failure was flaky, re-run the failed CI jobs on `main`, then re-run the
  release workflow. Otherwise fix it in a PR and release the next version.
- **A release job fails for a passing reason** (no free macOS runner, a network
  error). Use **Re-run failed jobs** on the release run: it repeats those jobs
  and the ones after them, from the same signed binaries. Nothing was
  published yet.
- **Tag Release says there is no `dev` branch.** Merging `dev` into `main`
  deleted it. Restore it from that pull request, then run **Tag Release**
  manually to open the back-merge PR.
- **The release workflow fails after tagging.** Fix the cause in a PR, delete
  the tag (`git push --delete origin vX.Y.Z`) and run **Tag Release** manually
  to tag `main` again. Or release the next patch version instead.
- **A published release is broken.** Don't move or reuse its tag. Release a new
  patch version with the fix, and describe the problem in that version's
  changelog section.
