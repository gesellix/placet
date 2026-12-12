# Guide

This guide sets up release-it for a repository: maintainer identities, the
team vault, delivery profiles, the workflow that receives secrets, and the
repository settings that make it safe. The reasoning behind each part is in
[the specification](spec/spec-v1.md); what release-it protects and what not is in
[security.md](security.md).

## How it works

Secrets live in `.release-it/vault/`, one file per secret, encrypted to the
post-quantum keys of every maintainer and signed by the maintainer who wrote
it. GitHub never stores them.

When a release job needs secrets, it runs the `receive` action. The action
creates an ephemeral key on the runner, binds it to the job with a GitHub
OIDC token, publishes the request and waits. A maintainer runs `release-it
deliver` on their machine. deliver checks that the key really belongs to
that job (repository, run, attempt, job, workflow, ref, environment) and
that `.release-it/delivery` allows the requested secrets for it, asks the
maintainer, and sends the secrets encrypted to the job's key. The job writes
them to memory-backed files, uses them, and the `cleanup` action removes
them.

A maintainer must be online while the job waits; that interactive delivery
is the approval.

## 1. Install

Download the binary for your platform from the
[releases](https://github.com/gesellix/release-it/releases) and check it
against `SHA256SUMS` (and, once available, with `gh attestation verify
<file> --repo gesellix/release-it`). Or build from source with Go:

```sh
go install github.com/gesellix/release-it/cmd/release-it@latest
release-it --version
```

release-it needs no other tools. It talks to GitHub with your `gh` login
(`gh auth login`) or `GITHUB_TOKEN`, but does not need the `gh` program.

## 2. Create your identity

Each maintainer runs this once:

```sh
release-it keygen
```

It asks for a passphrase and creates two keys: a post-quantum age key
(ML-KEM-768 + X25519) to decrypt the vault, and a signing key (Ed25519 +
ML-DSA-65) to sign what you write into it. Both are stored encrypted with
the passphrase in your configuration directory (`release-it/identity.age`
under `~/.config` on Linux, `~/Library/Application Support` on macOS,
`%AppData%` on Windows), or at `$RELEASE_IT_IDENTITY`.

`release-it recipient` prints your public keys again. They are public: share
them with the other maintainers. Keep the passphrase and the identity file to
yourself, and keep a backup of both: without them you cannot decrypt the
vault, and the other maintainers have to add you again with a new identity.

## 3. Set up the vault

In a checkout of the repository:

```sh
release-it init                                 # .release-it/maintainers, with you in it
release-it vault add android-keystore --file release.jks
release-it vault add android-keystore-password  # asks for the value without echo
release-it vault list                           # names only
release-it vault verify                         # decrypts everything, prints sizes and signers
```

`vault add` reads the value from `--file`, or from stdin (a pipe is read
completely and unchanged). It asks for your passphrase to sign the entry.
Secret names use lowercase letters, digits, `.`, `_` and `-`. Replace a
secret with `vault add --replace`, remove one with `vault remove` (it stays
in the git history; rotate it if it must be revoked).

Commit `.release-it/` through a pull request. The files hold only ciphertext
and public keys.

## 4. Add the other maintainers

1. The new maintainer runs `release-it keygen` and sends the output of
   `release-it recipient` (two lines: the `age1pq1...` key and the
   `release-it-sig1:...` key).
2. An existing maintainer adds them and re-encrypts the vault:

   ```sh
   release-it maintainers add <login> <age1pq1...> <release-it-sig1:...>
   ```

3. The change goes through a reviewed pull request. Compare the keys with
   the new maintainer over a channel other than the pull request.
4. `release-it maintainers check` confirms that every listed login has the
   maintain or admin role on GitHub.

To remove someone, `release-it maintainers remove <login>` re-encrypts the
vault without them. They may have kept copies of what they could decrypt, so
rotate those secrets (new keys, new tokens) and update the vault.

## 5. Describe which job gets which secrets

`.release-it/delivery` lists delivery profiles. A job receives secrets only
if exactly one profile fits it:

```
format: 1

[android]
workflow:    .github/workflows/release.yml
job:         sign
environment: release
ref:         refs/tags/v*
secrets:     android-keystore android-keystore-password
```

| Setting | Meaning |
|---|---|
| `workflow` | Path of the workflow file in the repository. |
| `job` | The job's name as GitHub shows it: its ID or its `name:`, with matrix values in parentheses. `*` matches any text and `?` one character, so `sign (*)` covers every matrix leg. deliver looks the name up through the job's OIDC token, so a job cannot claim another job's name. |
| `environment` | The GitHub Environment the job runs in. Required. |
| `ref` | One or more ref patterns, such as `refs/tags/v*` or `refs/heads/main`. |
| `secrets` | The secrets this job may receive. |
| `protected-ref` | `true` (the default) requires the ref to be protected by a branch or tag ruleset; `false` allows unprotected refs. See [issue #10](https://github.com/gesellix/release-it/issues/10). |

`ref` and `secrets` take several values separated by spaces and may be
repeated. Lines starting with `#` are comments.

## 6. Receive the secrets in the workflow

```yaml
jobs:
  sign:
    runs-on: ubuntu-latest
    environment: release
    timeout-minutes: 30
    permissions:
      contents: read
      id-token: write   # the OIDC token that binds the key to this job
    steps:
      - uses: actions/checkout@<sha> # <version>
        with:
          persist-credentials: false

      - id: secrets
        uses: gesellix/release-it/receive@<sha> # v0.1.0
        with:
          secrets: android-keystore android-keystore-password
          timeout: 15m

      - name: Build and sign
        env:
          SECRETS_DIR: ${{ steps.secrets.outputs.secrets-dir }}
        run: ./gradlew bundleRelease -Pkeystore="$SECRETS_DIR/android-keystore"

      - if: always()
        uses: gesellix/release-it/cleanup@<sha> # v0.1.0
        with:
          dir: ${{ steps.secrets.outputs.dir }}
```

- **Pin both actions to the commit SHA of a release.** `receive` installs the
  release-it binary that this commit names and checks it against the SHA-256
  checksum committed with it, so the pin covers the binary too. `version:`
  chooses another release known at that commit, or `source` to build from
  the action's source.
- **The secrets are files** in `secrets-dir`, one per secret, named like the
  secret, with mode 600, in memory-backed storage (`/dev/shm`) on Linux.
  Text values are masked in the log, line by line; binary values cannot be
  masked, so never print a secret. Pass the directory to the steps that need
  it, not job-wide.
- **Keep the job small.** Every step in it can read the secrets. Install
  tools and dependencies before `receive`, and use as few third-party
  actions as possible after it.
- **`cleanup` with `if: always()`** removes the secrets and the ephemeral
  key. Hosted runners are discarded after the job anyway; cleanup covers
  mistakes and self-hosted runners.

`.github/workflows/delivery-test.yml` in this repository is a complete,
working example.

## 7. Deliver

When the job waits for secrets:

```sh
release-it deliver
```

deliver finds the waiting run of a workflow listed in `.release-it/delivery`
(or takes `--run <id>`), approves a pending deployment if the Environment
requires reviewers, verifies the job's key, and shows what it found:

```
Verified: the key belongs to job "sign" of run 123 attempt 1 (profile [android]).
  workflow  owner/repo/.github/workflows/release.yml@refs/tags/v1.2.0 at <sha>
  ref       refs/tags/v1.2.0 (tag, protected), event push, by someone
  env       release
  secrets   android-keystore, android-keystore-password
Deliver these secrets to this job? [y/N]
```

Check that this is the run you expect, then answer `y` and enter your
passphrase. deliver publishes the encrypted payload, waits for the job to
confirm receipt, and removes the payload again. Matrix legs that have
asked for secrets by then are delivered one after another; run deliver again
for legs that ask later.

deliver writes to the repository with your GitHub login: it creates and
deletes a ref under `refs/release-it/` that holds only the encrypted payload,
and it approves deployments.

## 8. Repository settings

release-it relies on these; [issue #11](https://github.com/gesellix/release-it/issues/11)
tracks a command that checks them.

- **An Environment for the release job**, ideally with required reviewers
  and limited to the release refs. Without required reviewers, every run of
  the workflow starts the job, which then waits until its timeout if nobody
  delivers.
- **Rulesets for the refs in your profiles.** Protect release tags (only
  maintainers create them, nobody moves or deletes them) and the default
  branch. Protected refs are required by default (`protected-ref`).
- **CODEOWNERS for `.release-it/`** with required code owner reviews, so
  that changes to the maintainer list and the profiles need a maintainer's
  approval. The maintainer list is not signed yet (see
  [security.md](security.md)).
- **Immutable releases**, if you publish release assets.
- **Read-only default `GITHUB_TOKEN` permissions**, and actions pinned to
  commit SHAs.

## Upgrading from an earlier release-it

Identities, maintainer lists and vault entries written before signed vault
entries (format 1) still work after an upgrade:

1. Each maintainer runs `release-it keygen --upgrade`. It adds a signing key
   and keeps the age key; the old files stay as `*.v1`.
2. Each maintainer updates their entry:
   `release-it maintainers add --replace <login> $(release-it recipient)`.
3. One maintainer runs `release-it vault rekey`. It lists the unsigned
   entries and asks whether you vouch for them before signing them. Until
   then, `vault verify` and `deliver` refuse unsigned entries.

Problems? See [troubleshooting.md](troubleshooting.md).
