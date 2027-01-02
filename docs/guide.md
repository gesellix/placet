# Guide

This guide sets up placet for a repository: maintainer identities, the
repository vault, delivery profiles, the workflow that receives secrets, and the
repository settings that make it safe. The reasoning behind each part is in
[the specification](spec/spec-v1.md); what placet protects and what not is in
[security.md](security.md).

## How it works

Secrets live in `.placet/vault/`, one file per secret, encrypted to the
post-quantum keys of every maintainer and signed by the maintainer who wrote
it. GitHub never stores them unencrypted. Secrets that should not be in the
repository at all, for example because it is public, can stay on a
maintainer's machine instead
([local vaults](#local-vaults-secrets-from-a-command)).

When a release job needs secrets, it runs the `receive` action. The action
creates an ephemeral key on the runner, binds it to the job with a GitHub
OIDC token, publishes the request and waits. A maintainer runs `placet
deliver` on their machine. deliver checks that the key really belongs to
that job (repository, run, attempt, job, workflow, ref, environment) and
that `.placet/delivery` allows the requested secrets for it, asks the
maintainer, and sends the secrets encrypted to the job's key and signed by
the maintainer, as a short-lived git ref (`refs/placet/...`, the payload
ref). The job checks the signature, writes the secrets to memory-backed
files, uses them, and the `cleanup` action removes them.

A maintainer must be online while the job waits; that interactive delivery
is the approval.

Placet works with repositories on github.com. GitHub Enterprise Server is
not supported yet: the API host and the OIDC issuer are github.com's.

## 1. Install

Download the binary for your platform from the
[releases](https://github.com/gesellix/placet/releases) and check it
against `SHA256SUMS` and its build provenance attestation (`gh attestation
verify <file> --repo gesellix/placet`). Or build from source with Go:

```sh
go install github.com/gesellix/placet/cmd/placet@latest
placet --version   # the module version, such as v0.3.0
```

Placet needs no other tools. It talks to GitHub with your `gh` login
(`gh auth login`) or `GITHUB_TOKEN`, but does not need the `gh` program.

## 2. Create your identity

Each maintainer runs this once:

```sh
placet keygen
```

It asks for a passphrase and creates two keys: a post-quantum age key
(ML-KEM-768 + X25519) to decrypt the vault, and a signing key (Ed25519 +
ML-DSA-65) to sign what you write into it. Both are stored encrypted with
the passphrase in your configuration directory (`placet/identity.age`
under `~/.config` on Linux, `~/Library/Application Support` on macOS,
`%AppData%` on Windows), or at `$PLACET_IDENTITY`.

`placet recipient` prints your public keys again. They are public: share
them with the other maintainers. Keep the passphrase and the identity file to
yourself, and keep a backup of both: without them you cannot decrypt the
vault (see [Replace or lose a key](#replace-or-lose-a-key)).

## 3. Set up the vault

In a checkout of the repository:

```sh
placet init                                 # .placet/maintainers, with you in it
placet vault add android-keystore --file release.jks
placet vault add android-keystore-password  # asks for the value without echo
placet vault list                           # names only
placet vault verify                         # decrypts everything, prints sizes and signers
```

`init` takes your GitHub login from your `gh` login or `GITHUB_TOKEN`; on a
machine with neither, name it: `placet init --login <login>`.

`vault add` reads the value from `--file`, or from stdin (a pipe is read
completely and unchanged); at a terminal it asks for the value twice,
without echo. It asks for your passphrase to sign the entry.
Secret names use lowercase letters, digits, `.`, `_` and `-`. Replace a
secret with `vault add --replace`, remove one with `vault remove` (it stays
in the git history; rotate it if it must be revoked).

Commit `.placet/` through a pull request. The files hold only ciphertext
and public keys.

Sections 2 and 3 on a fresh machine, with dummy values:

![A terminal: placet keygen asks for a passphrase twice, placet recipient shows the public keys, placet init --login octocat creates the maintainers list, two vault add commands store a keystore file and a typed password, and vault verify prints both with their sizes and signer.](images/setup.gif)

### Replacing secrets

In a public repository, everybody can copy encrypted secrets and attack them
later: the vault's for good, in the git history, and those of a delivery, also
from a local vault, while the job waits (the payload ref, which `deliver`
deletes at the end; GitHub may keep its content for longer). Replace a secret
(a new key or token from where it was issued, the old one revoked, then
`vault add --replace` or an update in your password manager):

- at once when it may have leaked, or when a maintainer leaves;
- from time to time otherwise, for example when a token or certificate expires
  anyway. Prefer tokens that expire. Encrypting the same secret again does not
  help: the old copy still holds it.

Some secrets are hard to replace, such as the signing key of an Android app.
Keep those in a [local vault](#local-vaults-secrets-from-a-command): then they
are not in the git history, and only in the repository for the short time of a
delivery.

### Local vaults: secrets from a command

Instead of (or besides) the repository vault, `deliver` can take a secret
from the output of a command on your machine, for example a password
manager's CLI (for example a KeePass `.kdbx` database read with the PwdMgr
CLI, as in the example below). Nothing is committed, so this suits a project with one
releasing maintainer, or credentials you keep in your password manager
anyway. You describe these local vaults in a file of your own, in your
configuration directory and never in the working tree, so it cannot be
committed by mistake and serves every clone and worktree of the repository:

| System | File |
|---|---|
| Linux | `~/.config/placet/repos/<owner>/<repo>/vaults` |
| macOS | `~/Library/Application Support/placet/repos/<owner>/<repo>/vaults` |
| Windows | `%AppData%\placet\repos\<owner>\<repo>\vaults` |

`<owner>/<repo>` is the repository's `origin` remote, in lowercase (or
`--repo owner/name`). `PLACET_VAULTS` names a file instead. In a checkout
without an `origin` remote (and without `--repo` or `PLACET_VAULTS`) local
vaults cannot be found and are skipped; if you have local vaults at all,
placet says so on standard error.

```
format: 1

# Two vaults backed by KeePass .kdbx databases, read with the PwdMgr CLI.
# Any tool that prints the value on standard output works the same way.
[vault release-kdbx]
type:       command
passphrase: Master password of release.kdbx
secret android-keystore:          pwdmgr get --database ~/Secrets/release.kdbx --entry "Android keystore" --attachment release.jks
secret android-keystore-password: pwdmgr get --database ~/Secrets/release.kdbx --entry "Android keystore" --field password

[vault shared-kdbx]
type:       command
passphrase: Master password of shared.kdbx
secret apple-api-key: pwdmgr get --database ~/Secrets/shared.kdbx --entry "App Store Connect API" --attachment key.json
```

You can edit the file yourself, or let placet add an entry:

```sh
placet vault add android-keystore --to release-kdbx --create \
  --passphrase-prompt "Master password of release.kdbx" \
  -- pwdmgr get --database ~/Secrets/release.kdbx --entry "Android keystore" --attachment release.jks
```

Everything after `--` is the command; placet does the quoting for the file. It
runs the command once, shows the size of the value, and adds nothing if the
command fails or prints nothing, for example because it reads another
database than the vault's passphrase opens. `--no-verify` skips that, for an
entry that does not exist in the database yet.

`--create` creates the vault, and the file, if needed; without it, an unknown
vault name is an error. `--passphrase-prompt` is the text of the question,
never the passphrase itself, and only needed for a new vault. A passphrase
belongs to the vault, so give each database its own vault. `--replace` changes
the command of an existing entry. Comments and other entries stay as they are.

- Any number of vaults. `type: command` is the only type so far.
- A `secret <name>:` line holds the command line. It is split like a shell
  would (quotes, backslash escapes) but runs without a shell, so there is no
  expansion apart from a leading `~`. On Windows the backslash is an ordinary
  character instead, so `C:\Secrets\release.kdbx` works as written; quotes
  still group words, and a double quote character can only be written inside
  single quotes there. Its standard output is the value,
  unchanged (binary is fine, at most 16 MiB). A non-zero exit stops the
  delivery; the command's standard error is shown to you, its standard
  output never is.
- `passphrase:` is the prompt placet shows, at most once per run, and only
  when a requested secret comes from that vault. The answer plus a newline
  goes to the standard input of each of that vault's commands, and placet
  forgets it when it finishes, or as soon as a command of that vault fails
  (so a mistyped passphrase is asked for again with the next secret). Without
  `passphrase`, the command inherits your terminal and may ask for itself.
- placet sets no time limit on a command. Stop a stuck one with Ctrl-C,
  which ends the command and the delivery. A command that inherits the
  terminal may prompt for itself, and then waits for your answer.
- Vault names (`[vault <name>]`) use lowercase letters, digits, `_` and `-`
  (no `.`, unlike secret names).
- Secret names follow the same rules as in the repository vault. A name
  that exists in more than one vault (the repository vault included) is
  refused, so `deliver` never sends a different value than you expect.
- The file holds commands and paths, no secrets. Commands run with your
  rights, like a shell profile.

`placet vault list` shows where each entry comes from; `placet vault verify`
runs every command and prints sizes, never values. `vault add` writes to
the repository vault unless you pass `--to`. To move a secret from a local vault into it,
run `placet vault add <name> --from <local vault>`, then remove the local
entry (a name in both vaults is refused).

## 4. Add the other maintainers

1. The new maintainer runs `placet keygen` and sends the output of
   `placet recipient` (two lines: the `age1pq1...` key and the
   `placet-sig1:...` key).
2. An existing maintainer adds them and re-encrypts the vault:

   ```sh
   placet maintainers add <login> <age1pq1...> <placet-sig1:...>
   ```

3. The change goes through a reviewed pull request. Compare the keys with
   the new maintainer over a channel other than the pull request.
4. `placet maintainers check` confirms that every listed login has the
   maintain or admin role on GitHub.

To remove someone, `placet maintainers remove <login>` re-encrypts the
vault without them. They may have kept copies of what they could decrypt, so
rotate those secrets (new keys, new tokens) and update the vault.

## 5. Describe which job gets which secrets

`.placet/delivery` lists delivery profiles. A job receives secrets only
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
| `job` | The job's name as GitHub shows it: its ID or its `name:`, with matrix values in parentheses. A job of a workflow that this one calls (`uses: ./.github/workflows/build.yml`) is named `<caller> / <called>`, such as `android / build-apk`; `workflow` stays the calling file, and `environment` is the one of the called job. `*` matches any text and `?` one character, so `sign (*)` covers every matrix leg. deliver looks the name up through the job's OIDC token, so a job cannot claim another job's name. |
| `environment` | The GitHub Environment the job runs in. Required. |
| `ref` | One or more ref patterns, such as `refs/tags/v*` or `refs/heads/main`. Unlike in `job`, `*` and `?` do not match a `/`: `refs/heads/*` covers `main` but not `release/1.0`, which needs `refs/heads/release/*`. |
| `secrets` | The secrets this job may receive. |
| `protected-ref` | `true` (the default) requires the ref to be protected by a branch or tag ruleset; `false` allows unprotected refs. See [issue #10](https://github.com/gesellix/placet/issues/10). |

`ref` and `secrets` take several values separated by spaces and may be
repeated. Lines starting with `#` are comments.

Set up the Environment and the ref rulesets ([section 8](#8-repository-settings))
before the first delivery: `environment` is required, and an unprotected ref
is refused unless the profile says `protected-ref: false`. `placet settings
plan` lists what is missing.

`placet init` prints an example to start from. Check the file before the
first release with

```sh
placet profiles check
```

It reads the workflow files on the default branch and the repository's
Environments through the API, and lists your vaults (nothing is decrypted):
each workflow must exist, a job must fit the job pattern and use the
profile's environment, the environment must exist, and each secret must be
in the repository vault or your local vaults. It follows jobs that call a
workflow of the same repository, one level deep. Jobs named by a matrix or
an expression, jobs that call a workflow of another repository, and secrets
found in neither vault (another maintainer's local vault may have them),
are warnings.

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
        uses: gesellix/placet/receive@<sha> # <version>
        with:
          secrets: android-keystore android-keystore-password
          timeout: 15m

      - name: Build and sign
        env:
          SECRETS_DIR: ${{ steps.secrets.outputs.secrets-dir }}
        run: ./gradlew bundleRelease -Pkeystore="$SECRETS_DIR/android-keystore"

      - if: always()
        uses: gesellix/placet/cleanup@<sha> # <version>
        with:
          dir: ${{ steps.secrets.outputs.dir }}
```

- **Pin both actions to the commit SHA of a release.** `receive` installs the
  placet binary that this commit names and checks it against the SHA-256
  checksum committed with it, so the pin covers the binary too. `version:`
  chooses another release known at that commit, or `source` to build from
  the action's source.
- **The secrets are files** in `secrets-dir`, one per secret, named like the
  secret, with mode 600, in memory-backed storage (`/dev/shm`) on Linux.
  Text values are masked in the log, line by line; binary values cannot be
  masked, so never print a secret. Pass the directory to the steps that need
  it, not job-wide.
- **The job checks who delivered.** It reads `.placet/maintainers` at the
  run's commit through the API (`contents: read` is enough) and accepts only
  a payload signed by a maintainer listed there. If your placet directory is
  not `.placet` at the repository root, set the `config-dir` input.
- **Waiting costs API requests.** The job looks for the delivery every 5
  seconds (`interval`) during the first minute, then every 15, after 5
  minutes every 30. Each look is a request on the job's `GITHUB_TOKEN`,
  whose rate limit (1,000 requests per hour) the whole repository shares;
  a 15 minute wait takes about 50.
- **Keep the job small.** Every step in it can read the secrets. Install
  tools and dependencies before `receive`, and use as few third-party
  actions as possible after it.
- **`cleanup` with `if: always()`** removes the secrets and the ephemeral
  key. Hosted runners are discarded after the job anyway; cleanup covers
  mistakes and self-hosted runners.

`.github/workflows/delivery-test.yml` in this repository is a complete,
working example. For complete setups of real releases, see
[Release to Maven Central](maven-central.md) and
[Release apps to several stores](app-stores.md).

## 7. Deliver

When the job waits for secrets:

```sh
placet deliver
```

deliver finds the waiting run of a workflow listed in `.placet/delivery`
(or takes `--run <id>`), and waits up to `--timeout` for it to start if it
is not there yet. Runs on a branch or tag no profile allows, and pull request
runs, are skipped. deliver approves a pending deployment if the Environment
requires reviewers, also one that comes up while it waits (only when a
profile names that workflow, Environment and the run's branch or tag), verifies the job's key, and shows what it
found:

```
Verified: the key belongs to job "sign" (check run 456) of run 123 attempt 1 (profile [android]).
  workflow  owner/repo/.github/workflows/release.yml@refs/tags/v1.2.0 at <sha>
  ref       refs/tags/v1.2.0 (tag, protected), event push, by someone
  env       release
  secrets   android-keystore, android-keystore-password
Deliver these secrets to job "sign" of run 123? [y/N]
```

deliver reads `.placet/` from your checkout, not from the run's commit, so
it also delivers vault entries you have not committed. Run it in your own
working copy of the default branch: a checkout of an unreviewed branch would
bring that branch's profiles, maintainers and vault entries.

Check that this is the run you expect, then answer `y` and enter your
passphrase: it unlocks your identity, which decrypts secrets from the
repository vault and signs the payload. Commands of local vaults run only
after that answer, with their own passphrase prompts if configured. deliver
publishes the encrypted, signed payload, waits for the job to confirm
receipt, and removes the payload again. The job accepts the payload only if
your signing key is in `.placet/maintainers` at the commit the run started
from (see the [security model](security.md#what-the-runner-checks-before-using-a-payload)).
If the job runs an older `receive` action, deliver warns that it cannot
check the signature; update the action's pin. Matrix legs that have
asked for secrets by then are delivered one after another (a leg that is
refused or declined does not stop the others); run deliver again for legs
that ask later, or follow the release with `--tag` (below). deliver stops
waiting early when the run or job ends.

A real delivery into this repository's
[delivery test](../.github/workflows/delivery-test.yml), with test values: two
from the repository vault, two from a local vault, a KeePass database read
with the PwdMgr CLI:

![A terminal: the local vaults file with two pwdmgr get commands, then placet deliver finds the run, verifies that the key belongs to job receive, lists workflow, protected ref, environment and four secrets, two from the local vault; after y, the identity passphrase and the database's master password, it publishes the payload and the job confirms receipt.](images/deliver.gif)

### Following a release

A release often has several jobs that need secrets, in one run or in
several, and they ask at different times. Instead of starting deliver for
each, follow the whole release:

```sh
placet deliver --tag v1.2.0
```

deliver reads the tag's commit and lists the profiles that allow the tag,
with their secrets and where each comes from (secrets that no vault has are
listed as missing; a job that asks for one is refused). It asks once:

```
Deliver these secrets to the jobs of these profiles for commit <sha>, each job once, as they ask? [y/N]
```

Then it asks for your passphrases and reads every secret once, discarding
the values, so a wrong passphrase or a broken vault command shows now
rather than while a job waits. From then on it follows every run of those
workflows for that tag, also runs that a tag push or a published release
starts later, and serves each job when it asks, side by side: one job
waiting for its confirmation does not hold up the others. Each job is still verified as above, and the summary is
printed, followed by `approved  by your approval at the start` instead of
the question.

deliver asks one question at a time. While one is open, it goes on serving
the jobs your approval at the start covers, and reminds you of the open
question.

**You can leave the terminal after that.** What a later run may get is
decided by the profiles you approved, not by the run: its workflow file, job
and Environment must match one of them, on that tag and commit. Workflows
without a profile get nothing.

| Run on the tag | With `--tag` |
|---|---|
| Started by an event (tag push, release) | Served, also one that starts later while deliver still follows another. |
| Started by a release, if GitHub does not name its tag and the commit has several | Skipped, with a hint. Serve it with `placet deliver --run <id>`. |
| Started by hand (`workflow_dispatch`) before deliver | Listed before the question at the start, then served. |
| Started by hand after that | Skipped, with a hint. Serve it with `placet deliver --run <id>`. |

Whoever starts a run by hand chooses its inputs, so deliver does not serve
one you have not seen. That includes runs which another workflow starts
through the API (`gh workflow run`). Runs of `workflow_run` triggers belong to
the default branch, not to the tag, so `--tag` never serves them.

Two things still ask later, and wait if you are away: re-runs, and any job
after the passphrases were forgotten (`--keep-unlocked`, default 30 minutes).
For a longer release, set it to cover all of it.

The approval covers those profiles, that commit, and the attempt of each
run that deliver sees first, each job once. A re-run (a new attempt), or a
job that fits none of those profiles, is asked for job by job. If GitHub
does not answer for a moment before anything was sent to a job, deliver
tries that job again by itself, and the same goes for approving an
Environment. deliver
ends when every run it follows has ended and every delivery is done, or
after `--follow-timeout` (default 2 hours); Ctrl-C stops it and removes
any payload that is still published.

**What stays unlocked.** To serve jobs that ask later, deliver keeps your
identity and the passphrases of your local vaults in its memory, and says
so before it asks. They are kept on a best-effort basis out of reach:
encrypted, with the key in locked memory where the system allows it
(otherwise deliver warns that they are in plain memory). A program that can
read deliver's memory (running as you, or as an administrator) could still
get them, and with a vault's passphrase every entry of that vault. So:

- **Use a vault for this project's release secrets only**, for example a
  separate database of your password manager, with its own passphrase.
  Then even in the worst case nothing else leaks.
- **Keep the unlocked time short.** deliver forgets the passphrases
  `--keep-unlocked` after you entered them (default 30 minutes). A job that
  asks later makes deliver ask for them again, and the time starts anew.
  Set it to about as long as your release normally takes, for example
  `--keep-unlocked 20m`.

### Keeping the computer awake

While deliver waits, it asks the system not to sleep: macOS through the
system's `caffeinate` (ending with deliver), Windows through
`SetThreadExecutionState`, Linux through a sleep inhibitor of logind or
elogind (D-Bus `org.freedesktop.login1`). Where none is available, deliver
says so and goes on. A closed laptop lid may still put the computer to
sleep.

deliver writes to the repository with your GitHub login: it creates and
deletes a ref under `refs/placet/` that holds only the encrypted payload,
and it approves deployments.

### Replace or lose a key

placet never overwrites an identity: move the old `identity.age` and
`identity.pub` away before `placet keygen` creates a new one.

- **You lost your identity or its passphrase, or want a new one.** Create a
  new identity and send the output of `placet recipient` to another
  maintainer, who runs
  `placet maintainers add --replace <login> <age-key> <signing-key>`. That
  re-encrypts the vault to your new key and signs it again. You cannot do it
  yourself: the old identity is no longer in the list, and the new one
  cannot read the vault yet.
- **You are the only maintainer.** Nobody can read the vault without your
  identity, so keep a backup of it, and the originals of the secrets. To
  start over, move `.placet/maintainers` and `.placet/vault/` away, run
  `placet init` with the new identity, and add every secret again with
  `placet vault add`. The delivery profiles stay.
- **Someone else may have your identity and its passphrase.** Replace the key
  as above, and also rotate every secret in the vault: whoever has the old
  key can still read the vault's earlier versions in the git history.

## 8. Repository settings

Placet relies on settings of the repository that it does not control. Check
them once `.placet/delivery` has its profiles, and again when you change those:

```sh
placet settings check   # are they safe for deliveries?
placet settings plan    # what to change, with current and new values
placet settings apply   # show the plan, ask, and make the changes
```

They derive what is needed from the profiles. `check` and `plan` only read. `check` exits with
1 if something required is missing or too loose; `advice` lines do not change
that. `plan` lists what to create or tighten, what needs a decision or a change
in your files, and what stays as it is. Rules of yours with the same effect
count, whatever their name, and the plan never removes or loosens one.

`apply` makes the changes under "To create or tighten" and then runs the check
again. Everything else in the plan stays with you. It stops before changing
anything if a required setting cannot be read, or if the settings changed while
it asked. Know before you say yes:

- Nobody can move or delete a release tag then, not even an admin. To remove a
  wrong tag, switch the ruleset `release tags: keep` off for a moment. The same
  goes for a force push to the default branch.
- Workflows without a `permissions:` block get a read-only `GITHUB_TOKEN`. The
  plan names them. You can switch the default back in the repository's settings
  (Actions, General).

In a repository that is in use already, `apply` keeps your rules, and the
reviewers and wait timer of an Environment that it limits. If admins cannot
bypass such an Environment, it leaves the limit to you.

Run them as an admin of the repository. GitHub shows some settings, such as who
may bypass a ruleset, only to admins. If a required setting cannot be read,
`check` says so and exits with 1, so that a script never takes an unchecked
repository as safe. (`profiles check` only warns if it cannot check an
Environment.)

What placet needs:

- **An Environment for the release job**, ideally with required reviewers
  and limited to the refs of its profiles. Without required reviewers, every run of
  the workflow starts the job, which then waits until its timeout if nobody
  delivers.
- **A separate job and Environment for trusted publishing**, if you use
  it or another service that accepts GitHub's OIDC token. Every step of the
  receiving job can request such tokens (see
  [security.md](security.md#known-limitations)). So publish from another job
  with an Environment of its own, for example `publish`, protected like the
  first one, and have the service's trust rule require that Environment. If
  both jobs share an Environment today, create the second one, move the
  publishing job to it, and then change the rule at the service.
- **Rulesets for the refs in your profiles.** Protect release tags (only
  maintainers create them, nobody moves or deletes them) and the default
  branch. Protected refs are required by default (`protected-ref`).
- **CODEOWNERS for `.placet/`** with required code owner reviews, so
  that changes to the maintainer list and the profiles need a maintainer's
  approval. The maintainer list is not signed yet (see
  [security.md](security.md)).
- **Immutable releases**, if you publish release assets.
- **Read-only default `GITHUB_TOKEN` permissions**, and actions pinned to
  commit SHAs. Switching the default to read breaks workflows that rely on
  write, for example to publish packages or open pull requests. Give those a
  `permissions:` block first; `settings plan` lists the workflows without one.
- **No `pull_request` or `pull_request_target` trigger** on the workflows in
  your profiles. deliver refuses such runs, but their job would still start.

`settings check` requires the Environments and their limits, the rulesets, the
read-only default and workflows without pull request triggers. Required
reviewers, CODEOWNERS, immutable releases and separate jobs for other uses of
the OIDC token are advice. It does not check whether actions are pinned.

## Upgrading from an earlier placet

Identities, maintainer lists and vault entries written before signed vault
entries (format 1) can still be read and migrated after an upgrade:

1. Each maintainer runs `placet keygen --upgrade`. It adds a signing key
   and keeps the age key; the old files stay as `*.v1`.
2. Each maintainer updates their entry:
   `placet maintainers add --replace <login> $(placet recipient)`.
3. One maintainer runs `placet vault rekey`. It lists the unsigned
   entries and asks whether you vouch for them before signing them. Until
   then, `vault verify` and `deliver` refuse unsigned entries.

### Vault entries bound to the repository

Since vault format 3, each entry is signed for its repository (owner and
name), so that an entry copied from another repository's vault is refused
(see the [security model](security.md#known-limitations)). Entries
written before (format 2) are refused by `deliver` and `vault verify` with
`the secret is not bound to a repository (format 2)`. To migrate:

1. Every maintainer updates placet: versions before v0.6.0 cannot read the
   migrated vault. Then pull the default branch. The pinned `receive`
   action does not read the vault and can stay as it is.
2. One maintainer runs `placet vault rekey` in a checkout whose origin
   remote is the repository (or passes `--repo owner/name`). It lists the
   entries with who signed them and asks whether you vouch for them: check
   with the `git log` commands it prints that each was added to this
   repository, and was not copied from another one.
3. Commit `.placet/vault/` through a reviewed pull request.

### After renaming or transferring the repository

The entries stay bound to the old name until you change that:

1. Update the origin remote, since placet reads the repository's name from
   it: `git remote set-url origin git@github.com:<owner>/<name>.git`. With
   the old address, `vault rekey` binds the entries to the old name again.
2. Run `placet vault rekey`. It lists the entries as bound to the old name
   and asks whether you vouch for them. Its last line names the repository
   they are bound to now.
3. Commit `.placet/vault/` through a reviewed pull request.

### Signed payloads

Since deliveries are signed (request, payload and acknowledgement format
2), the receiving job checks who delivered:

- Update the pinned `receive` and `cleanup` actions. A job that still runs
  an older `receive` gets its secrets unsigned, and deliver warns about it.
- Every maintainer who delivers needs a signing key in `.placet/maintainers`
  at the commit the release starts from (step 1 and 2 above).
- deliver now always asks for your identity's passphrase, also when every
  secret comes from a local vault: the signing key is in your identity.

## Command reference

`placet <command> --help` shows the details. `init`, `maintainers`, `vault`,
`profiles`, `settings` and `deliver` accept `--dir <path>` after the command name, the repository
directory (default: the nearest directory with `.placet`; for `init`, the
working directory).

| Command | What it does |
|---|---|
| `keygen [--upgrade]` | Create your identity; `--upgrade` adds a signing key to an old one. `PLACET_IDENTITY` overrides its path. |
| `recipient` | Print your public keys, for `maintainers add`. |
| `init [--login <login>]` | Create `.placet/` with you as the first maintainer (login from your gh login by default). |
| `maintainers add <login> <age-key> [<signing-key>] [--replace] [--repo owner/name]` | Add a maintainer, or change their keys, and re-encrypt the vault. |
| `maintainers remove <login> [--yes] [--repo owner/name]` | Remove a maintainer and re-encrypt the vault without them (asks first). Another maintainer must remove you. |
| `maintainers list [--json]` | Show the maintainers and their keys; `--json` prints the full keys as `[{login, recipient, signing}]`. |
| `maintainers check [--repo owner/name]` | Compare the list with the GitHub roles of each login. |
| `vault add <name> [--file <path> \| --from <local vault>] [--replace]` | Sign and encrypt a secret into the repository vault (from stdin without `--file`; typed on a terminal, it is asked twice). |
| `vault add <name> --to <local vault> [--create] [--passphrase-prompt <text>] [--no-verify] [--replace] -- <command>...` | Add the command that prints a secret to your local vaults file, after running it once; nothing is committed ([local vaults](#local-vaults-secrets-from-a-command)). |
| `vault list [--json]` | Names and where each secret comes from; nothing is decrypted. `--json` prints `[{name, sources}]`, sources being `repository` or `local:<vault>`. |
| `vault verify` | Decrypt every secret and run every local vault command; prints sizes only. |
| `vault remove <name> [--yes]` | Remove a secret, after asking (it stays in the git history). |
| `vault rekey [--repo owner/name]` | Re-encrypt and re-sign every secret for the current maintainers and this repository; asks before signing entries that are not signed for it. |
| `profiles check [--repo owner/name]` | Check `.placet/delivery` against the workflow files, the Environments and the vaults ([section 5](#5-describe-which-job-gets-which-secrets)). |
| `settings check [--repo owner/name]` | Check that the repository's settings are safe for deliveries to the profiles; exits with 1 on problems ([section 8](#8-repository-settings)). |
| `settings plan [--repo owner/name]` | Show which settings to create or tighten, and what is left to you; changes nothing. |
| `settings apply [--repo owner/name] [--yes]` | Show the plan, ask, make its changes and check again; exits with 1 if a problem remains. |
| `deliver [--run <id> \| --tag <tag>] [--repo owner/name] [--timeout 15m] [--interval 3s] [--follow-timeout 2h] [--keep-unlocked 30m] [--yes]` | Deliver to a waiting run, or with `--tag` to every job of a release with one approval; `--timeout` applies to the wait for a run to start, for the request and again to each confirmation; `--yes` skips the questions. |
| `receive prepare`, `receive wait`, `cleanup` | The runner side, used by the actions. |
| `completion <shell>` | Shell completion script (bash, zsh, fish, powershell); completes secret names and logins too. |

Vault entries are bound to the repository: `vault add`, `vault verify`,
`vault rekey`, `maintainers add` and `maintainers remove` (when they
re-encrypt the vault) and `deliver` take it from the checkout's origin
remote, or from `--repo owner/name`. `vault list`, `vault add` and `vault
verify` use the same to find your local vaults file; `PLACET_VAULTS` names
that file directly.

placet exits with 0 on success, 2 for a mistake on the command line
(unknown command or flag, wrong number of arguments, flags that exclude
each other or have no effect, an empty or zero value), 130 when stopped
with Ctrl-C, and 1 for every other failure. In GitHub Actions a failure is
also reported as an error annotation, so the run's summary shows the
reason. After a delivery, the receiving job's step summary records who
delivered and signed which secrets (names only); it stays with the run
after the logs and artifacts have expired.

Problems? See [troubleshooting.md](troubleshooting.md).
