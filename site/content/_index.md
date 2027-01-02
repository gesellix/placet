---
title: Placet
---

# Release secrets that wait for a person

Placet delivers signing keys and store credentials into one approved GitHub
Actions job, when a maintainer says yes. They are never stored in GitHub
unencrypted, and there is no server to run.

[Read the guide](guide.md) or check [whether placet fits your project](when-to-use.md).

## How it works

1. **The secrets are in your repository, encrypted** to the post-quantum key
   of every maintainer, and signed by the maintainer who added them. Or they
   stay out of it: placet can read them from a maintainer's
   [password manager](guide.md#local-vaults-secrets-from-a-command) instead.
   Post-quantum, because anybody can copy a public repository today and try to
   open it with the quantum computers of the future.
2. **The release job asks, and waits.** It creates a key for this run only, and
   GitHub's OIDC token proves which job the key belongs to.
3. **A maintainer runs `placet deliver`**, which checks the job against the
   rules in the repository and asks for a confirmation.
4. **The job receives the secrets**, encrypted to its key, checks who sent
   them, uses them, and removes them.

```text
$ placet deliver
Verified: the key belongs to job "sign" (check run 456) of run 123 attempt 1 (profile [android]).
  workflow  owner/repo/.github/workflows/release.yml@refs/tags/v1.2.0 at <sha>
  ref       refs/tags/v1.2.0 (tag, protected), event push, by someone
  env       release
  secrets   android-keystore
Deliver these secrets to job "sign" of run 123? [y/N]
```

![A terminal: the local vaults file with two pwdmgr get commands, then placet deliver finds the run, verifies that the key belongs to job receive, lists workflow, protected ref, environment and four secrets; after y, the identity passphrase and the database's master password, it publishes the payload and the job confirms receipt.](images/deliver.gif)

A real delivery into placet's own delivery test, with test values, two of
them from a KeePass database through a password manager's command line.

## For teams without their own infrastructure

Each maintainer has their own key, there is no shared password, and any of
them can deliver a release, wherever they are. Where a registry offers trusted
publishing, use that; placet is for the signing keys and credentials that
remain.

Placet is at an early stage (0.x). Read the [security model](security.md),
including its known limitations, before you rely on it.

## Documentation

- [When to use placet](when-to-use.md): who it is for, and how it fits with
  other tools.
- [Guide](guide.md): from the first key to the first delivery.
- [Release to Maven Central](maven-central.md): a complete setup for a Java
  library.
- [Release apps to several stores](app-stores.md): Google Play, the App Store,
  the Microsoft Store and macOS, from one tag.
- [Security model](security.md): what placet protects, and what it does not.
- [Troubleshooting](troubleshooting.md): messages and what to do.
- [Specification](spec/spec-v1.md): the design and its reasoning.
