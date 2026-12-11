# Security Policy

release-it handles signing keys and release credentials, so security reports
are welcome and handled with priority.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Report it
privately through GitHub's private vulnerability reporting: the repository's
**Security** tab, **Report a vulnerability**.

Helpful details:

- the release-it version or commit (`go version -m $(which release-it)`)
- what an attacker can do, and what they need for it (write access to the
  repository, a maintainer's machine, a workflow run, the network, ...)
- steps to reproduce, with freshly generated test keys and no real secrets

A fix is released as a new version, and the release notes describe the
problem once the fix is out. Reporters are credited unless they prefer not to
be.

## Supported versions

release-it is in early development. Only the latest commit on `main` gets
security fixes until the first release; after that, the latest release.

## Security model

The full design and its reasoning are in [SPEC.md](SPEC.md). In short:

### What release-it protects

- **Release secrets are not stored in GitHub.** They live in a team vault in
  the repository, encrypted with age to every maintainer's post-quantum key
  (ML-KEM-768 + X25519), or on the releasing maintainer's machine.
- **Stored ciphertext stays confidential against future quantum computers.**
  Only hybrid post-quantum age recipients are accepted; SSH and X25519-only
  keys are refused.
- **Maintainer identities are encrypted with a passphrase** (age scrypt) on
  the maintainer's machine.

### Known limitations

- **Vault entries are not authenticated.** age does not show who encrypted a
  file, so anyone who can write to the repository can replace a vault entry
  and maintainers will still decrypt it. Changes to `.release-it/` must go
  through reviewed pull requests (see CODEOWNERS).
- **Removed maintainers keep what they decrypted before**, including through
  the git history. Revoking access means rotating the secrets.
- **A compromised maintainer machine** exposes that maintainer's identity once
  the passphrase is entered, and with it the vault.
- **Secrets delivered to a CI job** (planned) can be read by every step of
  that job, as with GitHub secrets today.

### Out of scope

- Attacks that require control over GitHub itself (its OIDC signing keys, the
  Environment approval).
- Weak passphrases chosen by maintainers.
