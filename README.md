# release-it

Securely release your artifacts: deliver signing keys and registry or store
credentials into approved CI runs, without storing them in GitHub.

Status: early development, no releases yet. The design is in
[SPEC.md](SPEC.md). Maintainer identities, the signed team vault and delivery
into CI runs work; user documentation follows.

## Install

Binaries for Linux, macOS and Windows are attached to each release, with
`SHA256SUMS` and, once this repository is public, a build provenance
attestation (`gh attestation verify <file> --repo gesellix/release-it`). Or build from
source:

```sh
go install github.com/gesellix/release-it/cmd/release-it@latest
```

In workflows, `gesellix/release-it/receive` installs the release that its
commit names and checks the binary against the checksum committed with it;
see `.github/workflows/delivery-test.yml` for a complete job.

## Maintainer identity

Each maintainer creates a post-quantum age identity (ML-KEM-768 + X25519)
once. It is stored encrypted with a passphrase in the user configuration
directory, or at `$RELEASE_IT_IDENTITY`.

```sh
release-it keygen      # asks for a passphrase, prints your public key
release-it recipient   # prints your public key again
```

## Team vault

```sh
release-it init                                # .release-it/maintainers, with you in it
release-it vault add pgp-key --file key.asc    # or pipe the value into stdin
release-it vault list
release-it vault verify                        # can you decrypt everything?

release-it maintainers add <login> <age1pq1...> <release-it-sig1:...>   # re-encrypts the vault
release-it maintainers remove <login>             # re-encrypts; rotate the secrets too
release-it maintainers check                      # maintain/admin role on GitHub?
```

Vault entries are signed by the maintainer who wrote them, and reading checks
the signature against `.release-it/maintainers`. Commit `.release-it/` and
change it only through reviewed pull requests: the maintainer list itself is
not signed.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as
described in [SECURITY.md](SECURITY.md).
