# CLAUDE.md

Entry point for Claude Code (or any agent or human) working on this
repository. Read it before touching code.

## What this project is

Placet delivers release secrets (signing keys, registry and store
credentials) into approved GitHub Actions runs, without storing them in
GitHub. The design, its history and the prior art are in
[docs/spec/spec-v1.md](docs/spec/spec-v1.md); the first draft is kept
unchanged in [docs/spec/spec-v0.md](docs/spec/spec-v0.md).

**Module:** `github.com/gesellix/placet`, binary `placet`.

## How a session should start

1. Read this file and the parts of the specification the task touches.
2. Run `make check` once to confirm the environment builds, lints and tests
   cleanly (it needs Docker for the linter and Node.js for the setup action's
   tests).

## Commands

```sh
make check          # gofmt, go vet, golangci-lint (Docker), Go and Node tests
make test-race      # tests with the race detector
make vuln           # govulncheck
make lint-actions   # actionlint and zizmor on .github/workflows
make semgrep        # Semgrep security rules
make build          # bin/placet
make test-js        # tests of the setup action (Node)
make site           # build the website into dist/site and check its links (Docker)
make release-check VERSION=vX.Y.Z   # reproduce a recorded release
make recordings     # re-record docs/images/setup.* (Docker)
make recording-deliver              # re-record a real delivery (asks for your passphrase)
```

Tool versions are pinned in the Makefile and in `tools/images/Dockerfile`;
CI uses the same ones. Keep both places in step when changing a version.

## Structure

- `cmd/placet`: main, wires the real terminal and GitHub client.
- `internal/cli`: cobra commands; thin, testable through `cli.Env`.
- `internal/identity`: a maintainer's identity: post-quantum age key and
  signing key, passphrase-encrypted.
- `internal/signing`: hybrid Ed25519 + ML-DSA-65 signatures.
- `internal/maintainers`: `.placet/maintainers`, the list of logins and
  public keys.
- `internal/vault`: `.placet/vault/<name>.age`, one encrypted, signed
  file per secret.
- `internal/profiles`: `.placet/delivery`, which job may receive which
  secrets.
- `internal/workflows`: reading workflow files (jobs, events, permissions).
- `internal/settings`: comparing the repository settings with what the
  profiles need (`settings check` and `settings plan`), and making
  the planned changes (`settings apply`); it only adds or tightens.
- `internal/localvault`: the maintainer's local vaults file (secrets from
  a command at delivery time) and running those commands.
- `internal/oidc`: verifying the runner's GitHub OIDC token.
- `internal/delivery`: request, payload and acknowledgement formats.
- `internal/deliver`: the maintainer side of a delivery.
- `internal/runner`: the runner side (`receive prepare/wait`, `cleanup`).
- `internal/github`: the GitHub API calls, through go-gh.
- `internal/compat`: fixtures of every format version.
- `internal/awake`: keeps the computer from sleeping while deliver waits.
- `internal/locked`: values in locked memory (passphrases, the identity).
- `internal/fsutil`: atomic and exclusive file writes.
- `internal/sections`: the `format:` / `[section]` / `key: value` line
  format that the delivery profiles and the local vaults file share.
- `internal/secret`: the secret name rule and the value size limit.
- `receive/`, `cleanup/`: the composite actions.
- `setup/`: Node action that installs a recorded release (`releases.json`,
  checksums per version); no dependencies, tests in `lib.test.js` and `install.test.js`.
- `tools/release`: the reproducible release build, recording or checking
  checksums.
- `tools/demo`: the terminal recordings in `docs/images` (VHS in Docker;
  see its README). Re-record when their output changes.
- `docs/`: the user guide, the security model and troubleshooting (quotes
  the real messages); keep them in step with the behaviour. `maven-central.md`
  and `app-stores.md` are recipes based on real consumers of placet.
- `site/`: the website (Hugo): landing page and layout. It mounts `docs/`,
  which stays the only source; `.github/workflows/pages.yml` publishes it.
- `docs/spec/`: the specification (`spec-v1.md`, current) and the first
  draft (`spec-v0.md`, kept unchanged).

## Load-bearing rules

- **Post-quantum recipients only.** Encrypt to `age.HybridRecipient`; never
  add SSH, X25519-only or plugin recipients (see the specification, section 3). Code
  that must use a deprecated classical key (a test that checks rejection)
  says why in its `nolint` comment. Maintainer signatures are hybrid as well
  (Ed25519 and ML-DSA-65, `internal/signing`); never a classical scheme
  alone.
- **Everything the user runs is built in.** placet must not need `gh`,
  `jq`, `curl`, `base64`, `unzip`, `gpg`, `age` or other tools on the
  maintainer's machine or the runner: GitHub API calls go through go-gh
  (with the `gh` login or `GITHUB_TOKEN`, not the `gh` binary), archives,
  hashes, encodings and JWTs through the standard library. This avoids
  missing tools and platform differences (macOS `base64` rejects unpadded
  base64url, for example). The one exception is `actions/upload-artifact` in
  the `receive` composite action, since artifacts cannot be uploaded through
  the public API.
- **Never print or log secret values**, in commands, errors or tests. Print
  names and sizes.
- **File formats carry a version** (identity, maintainers file, vault
  entries, delivery profiles, local vaults file, request, payload,
  acknowledgement). Newer
  placet versions read older formats. Fixtures of every format version
  live in `internal/compat/testdata/<format>/<version>/` and are never
  rewritten; a new version gets a new directory (see
  `internal/compat/compat_test.go`). The one exception so far: the rename
  from release-it to placet, before the repository was public, changed the
  name strings in place and regenerated the affected fixtures.
- **Write the maintainers file in the oldest format that fits its content.**
  Pinned `receive` actions of earlier releases read it, so a new format
  must not appear until someone uses what it adds. Applies from the next
  format (3) on; format 2 is the oldest one written.
- **Pin every action to a commit SHA** with a version comment, set
  `persist-credentials: false` on checkouts, and give jobs only the
  permissions they need. `make lint-actions` checks this.
- **Destructive git or filesystem actions need explicit confirmation** from
  the maintainer: history rewrites, deleting branches or files, force pushes.
  The maintainer pushes; agents commit locally and hand over the push
  command.

## Releases

1. In `CHANGELOG.md`, rename "Unreleased" to the version and date. User
   visible changes add their line there as they are made, with "Action
   needed" for what users have to do.
   `make release-record VERSION=vX.Y.Z` builds the committed HEAD (a `git
   archive` export, so uncommitted changes do not count) in the pinned Go
   image and adds the checksums to `setup/releases.json` as the new default. Entries
   are never changed or removed, also not by hand.
2. Commit that ("Release vX.Y.Z"); after it is on main, the maintainer tags
   that commit and pushes the tag. `.github/workflows/release.yml` rebuilds,
   compares and publishes. Do not create the GitHub release by hand: the
   workflow creates it with the binaries, and releases are immutable (a
   release made first takes the tag and cannot get binaries; v0.5.0 went
   that way).
3. The Go version in `go.mod` and the `golang` image in
   `tools/images/Dockerfile` must match; `tools/release` refuses otherwise.

## What never goes into this repo

This repository will be public. Never commit:

- **Real secrets**: signing keys, keystores, certificates, tokens, passwords,
  age identities, or vault files from a real project, also not expired or
  revoked ones. Tests generate their keys at runtime. The one exception is
  the fixture identity in `internal/compat/testdata`, a test key committed
  only passphrase-encrypted, with the passphrase in the test.
- **Personal data**: email addresses, names of private projects or
  repositories, machine names, local paths of a maintainer's machine.
- **Logs or CI output** that might contain any of the above.

If you find any of this in the tree, stop, tell the maintainer, and propose a
remediation before continuing.

### This repository's own `.placet/`

Committing `.placet/` (maintainers, delivery profiles, the encrypted
vault) is how placet is meant to be used; see
[docs/guide.md](docs/guide.md), sections 3 to 5. This repository does that
too, as a working example for `.github/workflows/delivery-test.yml`. It is
not a violation of the rules above, under these conditions:

- The vault holds **test values only** (`test-text`, `test-binary`), used
  nowhere else. Placet itself needs no release secrets. The profile also
  allows `test-local-text` and `test-local-binary`, dummies a maintainer
  provides from a local vault to try local vaults in a real delivery.
- The maintainer keys there are test keys; they may be dropped and replaced
  at any time (then: new identity, `maintainers add --replace`, re-add the
  test values).
- Changes go through reviewed pull requests, like in any repository that
  uses placet.
- Never add a real secret to it. Format changes migrate it like users'
  data (`keygen --upgrade`, `vault rekey`), not by rewriting the files.

## Disclaimers

Product and project names in the documentation are trademarks or names of
their owners, mentioned only to identify and compare approaches. Placet
is not affiliated with or endorsed by any of them.
