# Changelog

What changes for users, per version. **Action needed** marks what you have
to do when you update. The [releases](https://github.com/gesellix/placet/releases)
list every pull request.

## v0.9.0 (2026-12-26)

No file format or protocol change; updating the pinned actions is optional.

- New: `placet vault add <name> --to <local vault> -- <command>...` adds an
  entry to your local vaults file. It runs the command once and adds nothing if
  that fails (`--no-verify` skips it); `--create` creates a new vault. Your
  comments and other lines stay as they are. See the
  [guide](docs/guide.md#local-vaults-secrets-from-a-command).

## v0.8.0 (2026-12-24)

No file format or protocol change; updating the pinned actions is optional.

- New: `placet settings check` compares the repository's settings with what
  the delivery profiles need (Environments, rulesets, the default
  `GITHUB_TOKEN` permission, what starts the workflows), and exits with 1 if
  something required is missing or could not be read. `placet settings plan`
  shows what to change, with current and new values. Both only read.
  `placet settings apply` shows the plan, asks, and makes the changes; it never
  removes or loosens a rule. Run them as an admin of the repository. See the
  [guide](docs/guide.md#8-repository-settings).
- `deliver` recognizes a run of a published release (`on: release`) also when
  GitHub lists it with the release's target branch instead of its tag. Before,
  `--tag` did not see such a run, and `--run` refused it. If the commit has
  several tags and GitHub does not say which one was released, `--tag` skips
  the run and names the `--run` command for it.
- `deliver --tag` can no longer crash when a run also waits for the approval of
  several Environments that no profile names.

**Action needed, only if** a registry (trusted publishing) or cloud provider
accepts GitHub's OIDC token from the same Environment as your receiving job:

- **The risk:** a compromised build script or third-party action in the
  receiving job could publish a package in your name, or log in to your
  cloud account, even if no maintainer delivers anything. The job needs
  `id-token: write` for placet, and GitHub grants that to all of its steps.
  Each of them can therefore request a token that the registry or provider
  accepts, and placet's confirmation does not cover that.
- **What to do:** publish or log in from a separate job with its own
  Environment, and have the service accept only that Environment. A token
  from the receiving job is then refused. The
  [guide](docs/guide.md#8-repository-settings) has the steps.

## v0.7.1 (2026-12-22)

No file format or protocol change; updating the pinned actions is optional.

- `deliver --tag` no longer approves the Environment of a re-run without
  asking when the re-run starts at the moment deliver looks for pending
  approvals. Secrets that placet delivers were not affected: deliver checks
  the attempt again before it sends them.

## v0.7.0 (2026-12-22)

No file format or protocol change: vaults, profiles and pinned `receive`
actions of v0.6.0 keep working.

**Action needed, only if it applies to you:**

- Scripts that call placet: conflicting flags, `--keep-unlocked` or
  `--follow-timeout` without `--tag`, an empty `--tag` or `--file`, zero
  durations and mistyped subcommands now fail with exit code 2. They were
  ignored before.
- Jobs without an `environment` fail at once in `receive`. deliver never
  served them.
- `deliver` no longer serves runs of `pull_request` and
  `pull_request_target` events.
- `deliver --tag` skips runs started by hand (`workflow_dispatch`) after your
  approval. If you start releases by hand, start the workflow first. Runs
  that are there already are listed before the question.

Maintainer side:

- `deliver --tag` keeps going after temporary errors, asks one question at a
  time, and fails when every run ended without asking for secrets.
- `deliver` skips artifacts it cannot use instead of stopping, prints no
  control characters from GitHub, and removes its payload ref also after
  Ctrl-C, SIGTERM or a closed terminal.
- `maintainers add --replace` refuses to drop a signing key, and signs the
  vault again when one changes. `keygen --upgrade` can be repeated after an
  interruption.
- `vault list` and `vault verify` fail when `--dir` has no `.placet`.
- `profiles check` finds jobs that fit several profiles, and secrets that are
  in several local vaults.
- `init` in a subdirectory of a checkout asks for an explicit `--dir`.
- Error messages leave out tokens in the URL of the git remote.
- `deliver` says which version delivers to which repository and as whom, and
  when each job got its secrets.

Runner side:

- The log and the step summary name the version and the time.
- `receive` and the setup action try network steps again after temporary
  errors, and name what failed.
- `cleanup` warns when it gets no directory although one is left.

Documentation: what to do after renaming a repository, and when a key is
lost or suspect.

## v0.6.0 (2026-12-21)

- **Action needed:** run `placet vault rekey` once and commit
  `.placet/vault/`; `deliver` and `vault verify` refuse older entries. Every
  maintainer updates first. See
  [Vault entries bound to the repository](docs/guide.md#vault-entries-bound-to-the-repository).
- Security fix: vault entries are signed for their repository (vault format
  3), so an entry copied from another repository's vault is refused.
- The repository comes from the origin remote, or from `--repo`.

## v0.5.2 (2026-12-21)

- `deliver` waits for artifacts that are listed but cannot be downloaded yet.
- `profiles check` follows the jobs of called workflows.

## v0.5.1 (2026-12-20)

The code of v0.5.0, with binaries.

## v0.5.0 (2026-12-20)

No binaries; use v0.5.1.

- `deliver --tag` follows a whole release with one approval.
- Passphrases are kept in locked memory, and forgotten in time.
- `deliver` waits for a run to start, and keeps the computer awake.

## v0.4.0 (2026-12-13)

- **Action needed:** update the pinned `receive` action, so that it checks
  who signed the payload. Older pins still receive, with a warning.
- **Action needed:** `--dir` goes after the command
  (`placet vault list --dir …`).
- Payloads are signed by the delivering maintainer (protocol format 2).
- New: `placet profiles check`, `--json` for the lists, shell completion,
  exit codes 2 and 130.

## v0.3.0 (2026-12-12)

- New: local vaults. A maintainer can provide secrets from a command, such as
  a password manager's, instead of the repository vault.

## v0.2.0 (2026-12-12)

- The project is called placet (before: release-it), and so are its binary,
  its directory `.placet` and its actions.

## v0.1.0 (2026-12-12)

First release, as release-it.
