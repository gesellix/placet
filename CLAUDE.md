# CLAUDE.md

Entry point for Claude Code (or any agent or human) working on this
repository. Read it before touching code.

## What this project is

release-it delivers release secrets (signing keys, registry and store
credentials) into approved GitHub Actions runs, without storing them in
GitHub. The design, its history and the prior art are in [SPEC.md](SPEC.md);
the first draft is kept in [docs/spec-v0.md](docs/spec-v0.md).

**Module:** `github.com/gesellix/release-it`, binary `release-it`.

## How a session should start

1. Read this file and the parts of SPEC.md the task touches.
2. Run `make check` once to confirm the environment builds, lints and tests
   cleanly (it needs Docker for the linter).

## Commands

```sh
make check          # gofmt, go vet, golangci-lint (Docker), tests
make test-race      # tests with the race detector
make vuln           # govulncheck
make lint-actions   # actionlint and zizmor on .github/workflows
make semgrep        # Semgrep security rules
make build          # bin/release-it
```

Tool versions are pinned in the Makefile and in `.github/tools/Dockerfile`;
CI uses the same ones. Keep both places in step when changing a version.

## Structure

- `cmd/release-it`: main, wires the real terminal and GitHub client.
- `internal/cli`: cobra commands; thin, testable through `cli.Env`.
- `internal/identity`: a maintainer's post-quantum age identity
  (passphrase-encrypted).
- `internal/maintainers`: `.release-it/maintainers`, the list of logins and
  public keys.
- `internal/vault`: `.release-it/vault/<name>.age`, one encrypted file per
  secret.
- `internal/github`: the GitHub API calls, through the gh login.
- `internal/fsutil`: atomic and exclusive file writes.

## Load-bearing rules

- **Post-quantum recipients only.** Encrypt to `age.HybridRecipient`; never
  add SSH, X25519-only or plugin recipients (see SPEC.md section 3). Code
  that must use a deprecated classical key (a test that checks rejection)
  says why in its `nolint` comment.
- **Never print or log secret values**, in commands, errors or tests. Print
  names and sizes.
- **File formats carry a version** (maintainers file, vault entries). Newer
  release-it versions read older formats; add a fixture test for every format
  version that was released.
- **Pin every action to a commit SHA** with a version comment, set
  `persist-credentials: false` on checkouts, and give jobs only the
  permissions they need. `make lint-actions` checks this.
- **Destructive git or filesystem actions need explicit confirmation** from
  the maintainer: history rewrites, deleting branches or files, force pushes.
  The maintainer pushes; agents commit locally and hand over the push
  command.

## What never goes into this repo

This repository will be public. Never commit:

- **Real secrets**: signing keys, keystores, certificates, tokens, passwords,
  age identities, or vault files from a real project, also not expired or
  revoked ones. Tests generate their keys at runtime.
- **Personal data**: email addresses, names of private projects or
  repositories, machine names, local paths of a maintainer's machine.
- **Logs or CI output** that might contain any of the above.

If you find any of this in the tree, stop, tell the maintainer, and propose a
remediation before continuing.

## Disclaimers

Product and project names in the documentation are trademarks or names of
their owners, mentioned only to identify and compare approaches. release-it
is not affiliated with or endorsed by any of them.
