# Troubleshooting

Messages are quoted as placet prints them; parts in angle brackets vary.

For more detail from the `receive` step, re-run the job with "Enable debug
logging" (or set the repository variable `ACTIONS_STEP_DEBUG` to `true`):
the step then also shows which maintainers file it checks against and
each poll of the payload ref. Secret values are never logged.

## Delivery

### deliver: `no run of a workflow in .placet/delivery started within <timeout> (pass --run, or --tag to follow a release)`

No run of a workflow named in a profile was queued, waiting or in progress
during the wait. Check that the workflow path in the profile matches the
file (`.github/workflows/<name>.yml`) and that the run has started, and
pass `--run <id>` (the number in the run's URL) to choose it directly. Up
to placet v0.4, deliver did not wait and said `no waiting or running run of
a workflow in .placet/delivery (pass --run)`: GitHub lists a run that
started a moment ago only after a short delay, so start deliver again.

### deliver --tag: `no profile in .placet/delivery allows refs/tags/<tag>`

No profile's `ref` pattern fits the tag. Check the tag's name and the
profiles' `ref` lines.

### deliver --tag: `no run of a workflow in .placet/delivery started for <tag> within <timeout>`

The tag's commit has no run of a profiled workflow for that tag: the
workflow is not triggered by the tag, or its path in the profile does not
match the file. Runs of the same commit on a branch do not count.

### deliver --tag: `Skipping run <id>: <login> started it by hand after your approval ...`

The approval at the start covers runs started by hand only if deliver could
list them for you. Check who started the run and with which inputs, then
serve it with `placet deliver --run <id>`. For a release you start by hand,
start the workflow first, then `placet deliver --tag <tag>`.

### deliver --tag: `Skipping run <id>: its release is of <tag> or <tag> (GitHub does not say which) ...`

GitHub sometimes lists the run of a published release with the release's
target branch instead of its tag. deliver then takes the tag of the run's
commit. This commit has several tags, so the run may belong to another one
than you approved. Check the run, then serve it with `placet deliver --run
<id>`: the job's token names the tag, and deliver checks it against the
profile. deliver approves the Environment of such a run only if the profiles
allow every one of these tags.

### deliver --tag: `read <secret>: ...`

Reading the secrets once at the start failed, before any job was served: a
wrong passphrase, or a local vault command that fails. Fix it and start
again; nothing was delivered.

### deliver: `Skipping run <id>: no profile in .placet/delivery allows <workflow> on <ref>.`

The run's workflow is in a profile, but not for this branch or tag, for
example a push to `main` while the profile allows only `refs/tags/v*`.
deliver waits for a run that fits. If this run should get secrets, fix the
profile's `ref`.

### deliver: `the run was started by <event>: pull request runs get no secrets`

The job asked for secrets in a run of a `pull_request` or
`pull_request_target` event. Such a run may build code nobody reviewed, so
no profile allows it. Release from a tag or a protected branch.

### deliver: `several runs are active, pass --run with one of: ...`

More than one run could be meant. Pick one with `--run <id>`.

### deliver: `the run asked for no secrets within <timeout>`

The job did not reach the `receive` step in time, or it failed before.
Look at the run: a failed earlier step, a pending Environment approval that
deliver could not approve (you are not a required reviewer), or a queued job
waiting for a runner.

### deliver: `no profile in .placet/delivery for job "<name>" of <workflow>`

The job's name, as GitHub shows it, fits no `job:` pattern. Matrix jobs are
named with their values in parentheses (`sign (arm64)`); use `sign (*)` to
cover all legs. A job's `name:` replaces its ID in the name.

### deliver: `job "<name>" of <workflow> fits several profiles: ...`

Make the `job:` patterns (or the workflows) of the profiles distinct; a job
must fit exactly one profile.

### deliver: `profile [<name>] does not allow <secret>`

The job asked for a secret that its profile does not list under `secrets:`.
Add it to the profile, or remove it from the `secrets:` input of `receive`.

### deliver: `the runner's token does not fit: ...`

The job's OIDC token differs from the profile. The message lists each
difference:

- `ref "<ref>" does not match [<patterns>]`: the run is on a branch or tag
  the profile does not allow. Add the ref to `ref:`, or run the workflow on
  an allowed ref.
- `ref "<ref>" is not protected (ref_protected "false")`: the profile
  requires a protected ref (the default). Protect the branch or tag with a
  ruleset, or set `protected-ref: false` in the profile if that ref is meant
  to be unprotected.
- `environment "<a>", want "<b>"`: the job's `environment:` differs from the
  profile's.
- `workflow "<job workflow ref>", want "<b>" in <owner/repo>`: the job runs
  in another workflow file than the profile names, or in a reusable
  workflow of another repository at the same path.
- `check_run_id`, `run_id`, `run_attempt`, `repository_id` or `audience`
  differences: the request does not belong to this job or run. This should
  not happen in normal use; treat it as a possible attack and do not
  deliver.

### deliver: `the token is for check run "<a>", the artifact for "<b>"`

A job published a request under another job's name. deliver refuses it;
find out which step in that workflow did this.

### deliver: `job "<name>" is completed, not in progress`

The job finished (or was cancelled, or timed out) before deliver got to it.
Rerun the job and deliver while it waits.

### deliver: `secret "<name>" is signed by <login>, who is not a maintainer with a signing key`

The vault entry was written by someone who is not (or no longer) in
`.placet/maintainers` with a signing key. If you do not know who wrote it,
do not deliver: check the git history of the entry.

If that is expected (a former maintainer whose entry was merged after their
removal, or a login changed by hand in the file), `vault rekey` does not
help: it refuses entries of unknown signers. Either write the secret again
from its original, `placet vault add --replace <name>`. Or, without the
original, put the signer's old line back into `.placet/maintainers` (from
the git history) and run `placet maintainers remove <login>`: that checks
the entries against the old line and signs them again as you.

### `format 3 is newer than this placet supports (2), update placet`

Another maintainer uses a newer placet and has migrated the vault. Install
the current release.

### deliver: `the secret is unsigned (format 1): ...`

The entry was written by a placet version before signed vault entries.
See [Upgrading](guide.md#upgrading-from-an-earlier-placet).

### deliver: `the secret is not bound to a repository (format 2): ...`

The entry was written by a placet version before vault entries were bound
to their repository. See
[Vault entries bound to the repository](guide.md#vault-entries-bound-to-the-repository).

### deliver: `secret "<name>": the secret is bound to another repository: <owner/old>, not <owner/name> ...`

The entry was signed for another repository. Either this repository was
called `<owner/old>` before a rename or transfer (then
[bind the vault to the new name](guide.md#after-renaming-or-transferring-the-repository)),
or it was written in a checkout whose origin is a fork (pass `--repo
<owner/name>` to `vault add` and `vault rekey` there), or the file was copied from that repository's
vault. If you do not know which, do not deliver: check who committed the
file with `git log -- .placet/vault/<name>.age`.

### vault add, vault verify, vault rekey: `find the GitHub repository (or pass --repo owner/name): ...`

Vault entries are bound to the repository, which placet takes from the
checkout's origin remote. Add the remote, or pass `--repo owner/name`.

### deliver: `no <dir>/.placet/delivery: add a profile for the job that receives secrets ...`

deliver needs `.placet/delivery` to know which job may receive which
secrets. Add a profile (guide, section 5; `placet profiles check` prints an
example) and commit it.

### profiles check: `error ...` lines

Each error names the profile setting that does not fit the repository: a
workflow file missing on the default branch, no job whose name fits the
pattern, a job in another environment, an Environment missing in the
repository settings, or a secret in both the repository vault and a local
vault. Fix the profile or the workflow; deliver would refuse the same.

### settings check: `<setting>: could not read it: ...`

GitHub did not show a required setting, so the check counts it as a problem.
With `you are not an admin of <repository>`, have an admin run it: GitHub shows
the default `GITHUB_TOKEN` permission, classic branch protection and who may
bypass a ruleset only to those with enough rights. For an admin, the message
quotes GitHub's reason, for example a token without the needed scope, or a
GitHub plan without rulesets for private repositories.

### settings apply: `<n> required setting(s) of <repository> could not be read; nothing was changed`

placet stops, because a rule it cannot see may exist already. The plan above
the message lists the settings under "Unknown"; see the previous entry for the
reasons.

### settings apply: `... (<n> of <m> changes were made before it; ...)`

GitHub refused one change. The ones before it stay, and running the command
again continues with the rest. If the message says that refs are still to be
allowed in an Environment by hand, add them in the repository's settings
(Environments): until then, its jobs cannot start.

### deliver: `job <id> belongs to run <run> attempt <a>, not run <run> attempt <b>`

The run was re-run after the job asked for secrets, so the request belongs
to an older attempt. Deliver to the current attempt once its job asks.

### deliver: `run <run>, check run <id>: ... (nothing was published, trying again)`

With `--tag`, a temporary error (GitHub or the network) stopped a delivery
before anything was sent. deliver tries again in the next round, without
asking twice. If the run ends first, the last error is part of the result.

### deliver: `the runs of <tag> ended without asking for secrets`

Every run deliver followed has ended, and none of their jobs published a
request: an earlier job failed, the receiving job was skipped, or nobody
approved its Environment. Look at the runs.

### deliver: `not approving environment <env>: ... (approve it in GitHub if you mean to)`, `Not approving environment <env>: ...`

The run waits for an Environment, but no profile in `.placet/delivery`
names this workflow with this Environment and a ref pattern that fits the
run's branch or tag; pull request runs never fit. Approving would release
the Environment's secrets to a run that cannot get placet's anyway. Check
the profile, or approve in GitHub if the run needs the Environment for
something else.

### deliver: `refs/placet/... for job "<job>" exists already (left over from an interrupted delivery, or another delivery is in progress). Replace it?`

A payload ref for this job exists. Answer `y` if no other maintainer is
delivering to the same job right now; deliver replaces it. A ref nobody
wrote is harmless: the job accepts only payloads a maintainer signed.

### deliver: `job "<name>" is <status> and did not confirm receipt; see its receive step's log`

The job ended (failed, cancelled, or timed out) while deliver waited for its
confirmation. The `receive` step's log says why. deliver removed the
payload ref; rerun the job.

### deliver: `run <id> ended (<status>) without asking for secrets`

The run finished before its receiving job asked for secrets, for example
because an earlier job failed.

### deliver: `Ignoring artifact placet-request-<id>: ...`

An artifact with a request's name could not be read. deliver serves the
other jobs; the job behind it gets nothing.

### deliver: `Skipping the request of check run <id>: it has an acknowledgement already ...`

Usually the job got its secrets from an earlier delivery, and there is
nothing to do. If the job still waits, another job of the run uploaded an
artifact with the acknowledgement's name. No secret was exposed, but find
out which job did that before you re-run the waiting one.

### deliver: `stopped (Ctrl-C), ...`

You stopped deliver. The message says what was left: nothing delivered, or
the payload ref removed. Run deliver again while the job still waits.

### deliver: `Leaving refs/placet/...: another delivery to this job has replaced it.`

Another maintainer delivered to the same job and replaced your payload.
Their deliver removes it; there is nothing to do.

### deliver: `Could not delete refs/placet/...: ... (delete it by hand)`

The delivery is over, but removing the payload ref failed. The ref holds
only ciphertext for a job that has its key already, but delete it
(`git push origin :refs/placet/<name>`, or in the GitHub UI) so the next
attempt does not run into it.

### deliver: `the run did not confirm within <timeout> ...`

The job received nothing, failed while writing the secrets, or got them but
could not upload its acknowledgement. Look at the `receive` step's log.
deliver removed the payload ref; rerun the job if it did not continue.

### deliver: `GitHub API error, retrying: ...`, receive: `::warning::reading refs/placet/... failed, retrying: ...`

GitHub answered with a server error or a rate limit, or the network failed.
Both sides retry single calls a few times and keep polling until their
timeout, waiting longer after each failure (and as long as GitHub asks with
`Retry-After` or the reset time of a rate limit, but not beyond the timeout;
the message then says `retrying in <time>`). If the timeout passes during an outage, its message ends
with `(last error: ...)`. Other errors, such as a missing permission, end
the command at once.

### deliver: `artifact placet-request-<id> was listed, but could not be downloaded within <timeout>`

GitHub lists an artifact a moment before it can be downloaded, and deliver
looks again until its timeout. If that does not help, check
[githubstatus.com](https://www.githubstatus.com), then re-run the job.

### See the API requests

`GH_DEBUG=1 placet deliver` logs each request to GitHub with its status and
duration to standard error. `GH_DEBUG=api` adds headers and bodies: check
them before you share them.

### deliver: `GitHub authentication (run gh auth login, or set GH_TOKEN): ...`

Placet uses your `gh` login for github.com, or the token in `GH_TOKEN` or
`GITHUB_TOKEN`, for the API. Log in with `gh auth login`. Other hosts
(`GH_HOST`, GitHub Enterprise Server) are not supported.

### deliver or maintainers check: `remote url "<url>" is not on github.com (pass --repo owner/name)`

The repository is taken from the `origin` remote of the checkout. Pass
`--repo owner/name` when there is no such remote or it points elsewhere.
A user name or token in the URL is left out of the message.

### deliver: `you declined job "<name>" of run <id>, nothing was delivered. ...`

The job does not learn that you declined: it waits until its timeout. Run
`placet deliver --run <id>` to serve it after all, or cancel the run.

### init: `<dir> is a subdirectory of the checkout <root>: ...` or `placet is set up in <dir> already ...`

init usually belongs in the root of the checkout. Pass `--dir` with the
directory you mean; for one other than the root, set the receive action's
`config-dir` input too.

### deliver: `secret "<name>" is in more than one vault: ...` or `is in no vault`

A secret must be in exactly one place: the repository vault or one local
vault. Remove it from all but one (`placet vault list` shows where each name
comes from), or add it where it is missing. Nothing was delivered.

### `Local vaults were not looked up: find the GitHub repository ...`

Local vaults are found by the repository's owner and name, and placet could
not tell them (no `origin` remote, no `--repo`). Pass `--repo owner/name`,
add the remote, or set `PLACET_VAULTS` to the file.

### deliver: `secret <name> of vault <vault>: command "<tool>" failed: ...`

The command of a local vault exited with an error; its standard error is
shown above. With a `passphrase:` the cause is often a mistyped passphrase:
placet forgets it after a failure, so the next secret of that vault asks
again. A stuck command can be stopped with Ctrl-C.

## In the workflow

### receive: `no OIDC token available: the job needs "permissions: id-token: write"`

Add `id-token: write` (and `contents: read`) to the job's `permissions:`.

### receive: `no delivery within <timeout>`

Nobody delivered while the job waited. Run `placet deliver` while the
`receive` step runs, or raise `timeout:`. If a maintainer did run it, deliver
refused the request or they declined it; the job is not told. The reason is
in deliver's output.

### receive: `no GitHub token (is GITHUB_TOKEN passed to the step?)`

`receive wait` reads the payload with the job's token. The receive action
passes it; a custom step must set `GITHUB_TOKEN: ${{ github.token }}`.

### receive: `the OIDC token has no check_run_id claim; placet needs it to identify the job`

GitHub's OIDC tokens carry `check_run_id` on github.com. Without it placet
cannot tell matrix legs and attempts apart; GitHub Enterprise Server is not
supported yet.

### receive: `decrypt the payload: ...` or `the payload is for run ... not run ...`

The payload was made for another job key or another run, attempt or job,
for example a ref left over from an earlier attempt. Nothing was written.
Rerun the job and deliver again.

### receive: `the job has no environment, which every delivery profile requires: ...`

Add `environment: <name>` to the job, with the Environment its profile in
`.placet/delivery` names. Without one, deliver could never serve the job, so
it fails at once instead of waiting for its timeout.

### receive: `no secrets requested: set the "secrets" input of the receive action ...`

The `secrets` input is missing or empty, for example because an expression
in it gave an empty string.

### receive: `placet setup: release <version> of gesellix/placet: ...`, `placet setup: download of <file>: ...`

The setup step could not download the release, also after a few more
attempts for server errors and network failures. The end of the message is
the reason. Re-run the job; for `HTTP 403` or `HTTP 429`, the token's rate
limit may be used up, so wait first.

### cleanup: `::warning::cleanup got no directory, but there are work directories of placet receive ...`

The `dir` input was empty. Usually the step ID in
`${{ steps.<id>.outputs.dir }}` does not match the `receive` step. The
secrets of this job may still be on the runner, which matters on
self-hosted ones: fix the ID and remove the directory. The directory can
also belong to another job that runs on the same machine.

### receive: `<version> was released before the rename to placet and cannot be installed by this action; choose a later release`

The `version` input names a release from before the project was renamed.
Choose a later release, or leave `version` empty for the default of the
action's commit.

### receive: `version "<value>": expected vMAJOR.MINOR.PATCH, "source", or nothing for the default`

The `version` input is not a release name such as `v0.3.0`.

### receive: `no release of placet is recorded at this commit of the action ...`

The `receive` action is pinned to a commit before the first release. Pin it
to a release, or set `version: source`.

### receive: `placet <version> is not recorded at this commit of the action ...`

`version:` names a release newer than the pinned action knows. Pin the
action to that release, or leave `version:` empty.

### receive: `<asset>: checksum ... differs from the recorded ...; refusing it`

The binary on the release page differs from the checksum committed with the
action. Do not work around this; report it (see [SECURITY.md](../SECURITY.md)).

### `::warning::no memory-backed storage at /dev/shm, using RUNNER_TEMP for the secrets`

The runner (macOS, Windows, some containers) has no `/dev/shm`. The secrets
are written to `RUNNER_TEMP`, which may be on disk. Keep `cleanup` with `if:
always()`.

### receive: `the payload is unsigned (format 1); this runner accepts only payloads signed by a maintainer`

The ref held a payload without a signature. Either the maintainer ran a
placet older than the receive action (update placet on the maintainer's
machine and deliver again), or someone other than a maintainer created the
ref: check who did in the repository's audit log before going on.

### receive: `the payload is signed by <login>, who is not a maintainer with a signing key in the maintainers list of this commit`

The job checks the signature against `.placet/maintainers` at the commit the
run started from (`GITHUB_SHA`). The maintainer is missing there, or has no
signing key in that version of the file: they were added after the release
commit, or have not run `placet keygen --upgrade` and `maintainers add
--replace` yet. Start the release from a commit with the updated list. If
`<login>` is nobody you know, someone else created the ref.

### receive: `the payload's signature by <login>: the signature does not verify`

The payload names a maintainer but was not signed with their key, or was
changed. Treat it as an attempt to plant values: nothing was written. Check
who created the `refs/placet/...` ref.

### receive: `no .placet/maintainers at commit <sha>: ...`

The job could not read the maintainers list at its own commit. Set the
receive action's `config-dir` input if the placet directory is not
`.placet` at the repository root, and make sure the job has
`permissions: contents: read`.

### receive: `the payload holds [...], the request asked for [...]`

The payload does not contain exactly the requested secrets. A current
`deliver` never sends that; nothing was written.

### deliver: `warning   this job runs an older receive action (request format 1) ...`

The job's pinned `receive` action predates signed payloads and cannot check
who delivered. deliver still sends the secrets, unsigned. Update the pin to
a current release of the action.

### deliver: `Ignoring acknowledgement artifact <id>: ...`

An artifact with the acknowledgement's name did not carry the value only
the receiving job can know, or does not hold the acknowledgement at all, so
another job of the run (or an older `receive`) uploaded it. deliver keeps
waiting for the real one.

### A job signs with the wrong certificate, for example the CA's

Not a placet message: placet delivers the file unchanged, so the signing
tool sees what was in the vault. A PKCS#12 file (`.p12`) exported with the
whole certificate chain can hold the CA certificate next to yours, and some
tools (rcodesign, for one) may then sign with the CA certificate. Export
the `.p12` with only your signing certificate and its key, replace the
entry (`placet vault add --replace`, or in your local vault), and re-run
the job. `openssl pkcs12 -info -nokeys -in <file>.p12` lists the
certificates in a file without its keys.

## Maintainers and vault

### `your identity has no signing key: run placet keygen --upgrade ...`

Your identity has no signing key yet (made by an earlier placet). Run
`placet keygen --upgrade`, then update your entry with `placet
maintainers add --replace <login> $(placet recipient)`.

### `maintainers add`: `not a post-quantum age public key (age1pq1...)`

Only post-quantum age keys are accepted. The new maintainer creates one with
`placet keygen` and sends the output of `placet recipient`.

### `vault verify` or `vault add` cannot decrypt

You are not (yet) a recipient: another maintainer has to add you
(`maintainers add`), or re-encrypt the vault (`vault rekey`) after your key
changed.

### `invalid secret name "<name>": use lowercase letters, digits, '.', '_' and '-' (at most 64)`

Rename the secret accordingly.
