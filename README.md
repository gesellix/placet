# <img src="site/static/favicon.svg" width="32" height="32" alt="" align="top"> Placet

Securely release your artifacts: deliver signing keys and registry or store
credentials into approved CI runs, without storing them in GitHub.

Secrets live in the repository vault (`.placet/vault/`), encrypted to every
maintainer's post-quantum key and signed by the maintainer who wrote them.
If you do not want them in the repository, not even encrypted, a maintainer
can keep them locally instead, for example in a password manager that placet
reads through its command line.
When a release job needs them, it waits; a maintainer runs `placet
deliver`, which checks that the job is the one its delivery profile allows
(bound through GitHub's OIDC token) and sends the secrets encrypted to that
job only.

**Why post-quantum:** anybody can copy a public repository today and try to open
it years later. So placet encrypts secrets with hybrid post-quantum keys only
(ML-KEM-768 + X25519), for which no practical attack is known, with or without a
quantum computer. That is no guarantee for decades, so
[replace secrets from time to time](docs/guide.md#replacing-secrets). What stores
and registries require, such as PGP, Android and Apple signatures, stays
classical. See the [security model](docs/security.md).

Status: early development (0.x). Formats are versioned and newer versions
read older ones, but details may still change. The design is in
[docs/spec/spec-v1.md](docs/spec/spec-v1.md).

## Where placet fits

Placet is for maintainers and teams without their own secret
infrastructure, also when they are spread around the world. Each maintainer
has their own key, and there is no server and no shared password.

- Where a registry offers trusted publishing (OIDC), use that. Placet covers
  what remains: signing keys, and credentials for targets such as Maven
  Central, the Apple stores or the Microsoft Store.
- Sigstore (cosign) and build attestations complement placet: they show where
  an artifact was built, but do not replace the signatures stores require.
- A maintainer confirms each delivery, so placet does not suit releases that
  must run unattended.

[When to use placet](docs/when-to-use.md) compares it with other tools and
describes how a distributed team can trust it.

## Documentation

- [When to use placet](docs/when-to-use.md): who it is for, how it fits with
  other tools, trust in a distributed team.
- [Guide](docs/guide.md): identities, the vault, delivery profiles, the
  workflow, delivering, repository settings.
- [Release to Maven Central](docs/maven-central.md): a complete setup for a
  Java library, with Gradle or Maven.
- [Release apps to several stores](docs/app-stores.md): Google Play, the App
  Store, the Microsoft Store, and signed Android and macOS downloads.
- [Security model](docs/security.md): what placet protects, what it relies
  on, known limitations.
- [Troubleshooting](docs/troubleshooting.md): messages and what to do.
- [Changelog](CHANGELOG.md): what changes per version, and what to do when
  you update.

## Quick start

A real delivery into this repository's delivery test, with test values (two
of them from a local vault, a KeePass database read with a password
manager's command line):

https://github.com/user-attachments/assets/75d485bd-28c7-4d24-a89d-048f67e1fc86

Recordings in the repository: [the first steps](docs/images/setup.gif)
(identity, vault) and [a real delivery](docs/images/deliver.gif), also as
video ([first steps](docs/images/setup.mp4), [delivery](docs/images/deliver.mp4))
and in the [guide](docs/guide.md).

In a checkout whose `origin` remote is the GitHub repository (or pass
`--repo owner/name`):

```sh
placet keygen                                # your identity, once
placet init                                  # .placet/, with you as maintainer
placet vault add android-keystore --file release.jks
placet maintainers add <login> <age1pq1...> <placet-sig1:...>
```

`.placet/delivery` says which job may receive which secrets:

```
format: 1

[android]
workflow:    .github/workflows/release.yml
job:         sign
environment: release
ref:         refs/tags/v*
secrets:     android-keystore
```

`placet profiles check` compares it with the workflow and your vaults, and
`placet settings plan` lists the repository settings to change
(`placet settings apply` changes them after asking).
Commit `.placet/` (the secrets in it are encrypted) through a pull request.

The job receives them as files. `<sha>` is the commit of the
[release](https://github.com/gesellix/placet/releases) you pin:

```yaml
    environment: release
    permissions:
      contents: read
      id-token: write
    steps:
      - id: secrets
        uses: gesellix/placet/receive@<sha> # <version>
        with:
          secrets: android-keystore
      - env:
          SECRETS_DIR: ${{ steps.secrets.outputs.secrets-dir }}
        run: ./build.sh "$SECRETS_DIR/android-keystore"
      - if: always()
        uses: gesellix/placet/cleanup@<sha> # <version>
        with:
          dir: ${{ steps.secrets.outputs.dir }}
```

While it waits, a maintainer runs `placet deliver`. Before the first
release, give the job a GitHub Environment and protect the release tags with
a ruleset: profiles require both by default (see the guide, section 8).

## Install

Binaries for Linux, macOS and Windows are attached to each
[release](https://github.com/gesellix/placet/releases), with
`SHA256SUMS` and a build provenance attestation
(`gh attestation verify <file> --repo gesellix/placet`). Or
build from source:

```sh
go install github.com/gesellix/placet/cmd/placet@latest
```

The `receive` action installs the release its commit names and checks the
binary against the checksum committed with it.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as
described in [SECURITY.md](SECURITY.md).

Product and project names are trademarks or names of their owners, mentioned
only to identify them; placet is not affiliated with or endorsed by any
of them.
