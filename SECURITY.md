# Security Policy

release-it handles signing keys and release credentials, so security reports
are welcome and handled with priority.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Report it
privately through GitHub's private vulnerability reporting: the repository's
**Security** tab, **Report a vulnerability**.

Helpful details:

- the release-it version (`release-it --version`) or commit
- what an attacker can do, and what they need for it (write access to the
  repository, a maintainer's machine, a workflow run, the network, ...)
- steps to reproduce, with freshly generated test keys and no real secrets

A fix is released as a new version, and the release notes describe the
problem once the fix is out. Reporters are credited unless they prefer not to
be.

## Supported versions

release-it is in early development (0.x). Security fixes go into the latest
release only; update the pinned `receive` and `cleanup` actions to it.

## Security model

What release-it protects, what it relies on and its known limitations are
described in [docs/security.md](docs/security.md). The most important
limitation today: the maintainer list (`.release-it/maintainers`) is not
signed, so changes to `.release-it/` must go through reviewed pull requests
with CODEOWNERS.
