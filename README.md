# release-it

Securely release your artifacts: deliver signing keys and registry or store
credentials into approved CI runs, without storing them in GitHub.

Status: early development. The design is in [SPEC.md](SPEC.md). So far,
maintainer identities and the team vault work; delivery into CI runs does not
exist yet.

## Install

```sh
go install github.com/gesellix/release-it/cmd/release-it@latest
```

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

release-it maintainers add <login> <age1pq1...>   # re-encrypts the vault
release-it maintainers remove <login>             # re-encrypts; rotate the secrets too
release-it maintainers check                      # maintain/admin role on GitHub?
```

Commit `.release-it/` and change it only through reviewed pull requests: anyone
who can write to the repository can encrypt a value to the maintainers' public
keys, and age does not show who did.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as
described in [SECURITY.md](SECURITY.md).
