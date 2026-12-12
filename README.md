# release-it

Securely release your artifacts: deliver signing keys and registry or store
credentials into approved CI runs, without storing them in GitHub.

Secrets live in the repository as a team vault, encrypted to every
maintainer's post-quantum key and signed by the maintainer who wrote them.
When a release job needs them, it waits; a maintainer runs `release-it
deliver`, which checks that the job is the one its delivery profile allows
(bound through GitHub's OIDC token) and sends the secrets encrypted to that
job only.

Status: early development (0.x). Formats are versioned and newer versions
read older ones, but details may still change. The design is in
[docs/spec/spec-v1.md](docs/spec/spec-v1.md).

## Documentation

- [Guide](docs/guide.md): identities, the vault, delivery profiles, the
  workflow, delivering, repository settings.
- [Security model](docs/security.md): what release-it protects, what it relies
  on, known limitations.
- [Troubleshooting](docs/troubleshooting.md): messages and what to do.

## Quick start

```sh
release-it keygen                                # your identity, once
release-it init                                  # .release-it/, with you as maintainer
release-it vault add android-keystore --file release.jks
release-it maintainers add <login> <age1pq1...> <release-it-sig1:...>
```

`.release-it/delivery` says which job may receive which secrets:

```
format: 1

[android]
workflow:    .github/workflows/release.yml
job:         sign
environment: release
ref:         refs/tags/v*
secrets:     android-keystore
```

The job receives them as files:

```yaml
    environment: release
    permissions:
      contents: read
      id-token: write
    steps:
      - id: secrets
        uses: gesellix/release-it/receive@<sha> # v0.1.0
        with:
          secrets: android-keystore
      - env:
          SECRETS_DIR: ${{ steps.secrets.outputs.secrets-dir }}
        run: ./build.sh "$SECRETS_DIR/android-keystore"
      - if: always()
        uses: gesellix/release-it/cleanup@<sha> # v0.1.0
        with:
          dir: ${{ steps.secrets.outputs.dir }}
```

While it waits, a maintainer runs `release-it deliver`.

## Install

Binaries for Linux, macOS and Windows are attached to each
[release](https://github.com/gesellix/release-it/releases), with
`SHA256SUMS` and, once this repository is public, a build provenance
attestation (`gh attestation verify <file> --repo gesellix/release-it`). Or
build from source:

```sh
go install github.com/gesellix/release-it/cmd/release-it@latest
```

The `receive` action installs the release its commit names and checks the
binary against the checksum committed with it.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as
described in [SECURITY.md](SECURITY.md).

Product and project names are trademarks or names of their owners, mentioned
only to identify them; release-it is not affiliated with or endorsed by any
of them.
