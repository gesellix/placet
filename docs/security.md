# Security model

What placet protects, what it relies on, and what it does not protect.
The design and its reasoning are in [the specification](spec/spec-v1.md) (sections 5 to 8
and 11). To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## What placet protects

- **Release secrets are not stored in GitHub unencrypted.** You choose where
  each one lives: in the repository, as ciphertext encrypted to every
  maintainer (`.placet/vault/`), or only on a maintainer's machine, where a
  command such as a password manager's CLI provides it at delivery time (see
  [local vaults](#local-vaults)). In both cases a delivery passes through
  GitHub for a short time, encrypted to the job's key. A leaked repository, a
  leaked `GITHUB_TOKEN` or a compromised workflow outside the release job does
  not expose them.
- **Only the approved job receives them, only during its run.** deliver
  sends a secret only to a job whose ephemeral key is bound to it by a
  GitHub OIDC token, and only if a delivery profile allows that job, ref,
  environment and workflow to receive it. A maintainer confirms each
  delivery. deliver approves an Environment only for a run whose workflow,
  Environment and branch or tag fit a profile, since the approval also
  releases the Environment's own secrets. Runs started by a pull request
  event get nothing, also `pull_request_target`, whose ref is the protected
  base branch although the job may build the pull request's code.
- **Stored ciphertext stays confidential against future quantum
  computers.** The vault and the payload use hybrid post-quantum age
  recipients (ML-KEM-768 + X25519) only; SSH and X25519-only keys are
  refused.
- **Vault entries are authenticated.** Each entry carries the login and a
  hybrid signature (Ed25519 + ML-DSA-65) of the maintainer who wrote it,
  inside the encryption. Reading checks it against the maintainer list, so
  someone with write access cannot plant or alter an entry. Each entry also
  carries its name, so a file renamed to another secret's name is refused,
  and the repository (owner/name) it was written for, so an entry copied
  from another repository's vault is refused, also when a maintainer of
  both repositories signed it.
- **Maintainer identities are encrypted with a passphrase** (age scrypt) on
  the maintainer's machine.
- **The binaries the actions run are pinned.** `receive` installs the
  placet release that its commit names and checks it against a SHA-256
  checksum committed with that commit. Release binaries are built
  reproducibly, and a release is published only if the release workflow's
  build matches the checksums a maintainer recorded.

## What deliver checks before delivering

For each request, `placet deliver`:

1. verifies the job's OIDC token against GitHub's published keys (issuer,
   signature, expiry while the run is active), with an audience derived
   from the job's ephemeral public key;
2. checks that the token's `check_run_id` matches the job that published the
   request, and looks that job up through the API: it must belong to the
   current run and attempt and be in progress;
3. picks the profile by that job's real name; a job that fits no profile, or
   several, is refused;
4. checks the token's repository, run, attempt, workflow, ref (and its
   protection, unless the profile allows unprotected refs) and environment
   against the profile, and that the requested secrets are allowed;
5. checks the signature of every vault entry it sends, and that the entry
   was written for this repository;
6. shows the result and asks the maintainer.

With `deliver --tag`, step 6 is one question at the start instead of one
per job: the maintainer approves the profiles that allow the tag, for the
tag's commit. Steps 1 to 5 still run for every job. The approval covers
only jobs whose profile was in that list, of runs of that commit, in the
attempt deliver saw first, each job once; a re-run (new attempt) or any
other job is asked for one by one. Approving pending deployments of the
listed environments is covered the same way. What a maintainer approves up
front is therefore what the profiles in `.placet/delivery` already allow,
for one commit: the profiles, protected by review and CODEOWNERS, remain
the boundary.

The payload is encrypted to the job's ephemeral key and bound to the run,
attempt and job, so it cannot be replayed into another job.

## What the runner checks before using a payload

Anyone can encrypt to the job's ephemeral key: it is in the request
artifact, next to the run, attempt and job the payload must name. So the
payload carries a hybrid signature (Ed25519 + ML-DSA-65) of the delivering
maintainer, inside the encryption, and `receive` accepts it only if:

1. the signer is in `.placet/maintainers` **at the run's own commit**
   (`GITHUB_SHA`, read through the API with the job's `contents: read`; set
   the action's `config-dir` if `.placet` is elsewhere) and has a signing
   key there, and the signature verifies;
2. it is made for this repository, this job's key, and this run, attempt
   and job;
3. it holds exactly the secrets the job asked for.

Unsigned payloads are refused, so someone who can create refs in the
repository (a collaborator with write access, or another job with
`contents: write`) cannot hand the release job values of their choice. The
runner writes nothing before these checks pass. Its log names the
maintainer who delivered.

The acknowledgement echoes a random value from inside the payload, so an
acknowledgement that another job of the run uploads under the same name is
ignored.

A job that runs an older `receive` action (before the payload was signed)
still receives its secrets, unsigned, and deliver warns about it. Update
the pinned `receive` action to get the check.

## Local vaults

A maintainer can configure local vaults (see the
[guide](guide.md#local-vaults-secrets-from-a-command)): secrets that come from
the output of a command, such as a password manager CLI, at delivery time.
The two kinds are protected differently:

- The guarantees about vault entries above (encryption to the maintainers,
  signatures, the maintainer list) apply to the **repository vault only**. A
  local vault is protected by the tool behind it and by the maintainer's
  machine; placet adds no encryption, signature or review step.
- The local vaults file lives in the maintainer's configuration directory,
  outside the repository. It holds commands and paths, no secrets, and is
  trusted like a shell profile: whoever can change it can run commands as the
  maintainer.
- The commands run only after the maintainer confirmed the delivery, without
  a shell. Their standard output is neither logged nor printed; their
  standard error is shown.
- A vault's passphrase is asked for once per run, passed on the commands'
  standard input and wiped from placet's memory at the end of the run, or
  as soon as one of the vault's commands fails. Until then it is kept in a
  memguard enclave: encrypted, with the key in locked memory (not swapped,
  left out of core dumps where the system allows it), and plain only while
  a command reads it, through a pipe written straight from a locked buffer.
  Where memory cannot be locked (a low `RLIMIT_MEMLOCK`), it is kept in
  plain memory and deliver warns. Command output is held as bytes and wiped
  after use; the buffer that collects a command's output wipes its old
  arrays when it grows. The decrypted identity file is kept the same way;
  its keys are parsed for each use and are then ordinary Go values, and the
  libraries that encrypt the delivery keep their own copies. Some copies
  cannot be wiped: the Go runtime may keep its own, and the identity
  passphrase passes through one string on its way to the age library.
  `deliver --tag` keeps all this for longer (see below). Other
  processes of the same user may still read a command's arguments, so a
  command must not take the secret as an argument.
- A secret name present in several vaults is refused, so a local entry cannot
  silently shadow (or be shadowed by) a signed one.
- Delivery still checks the OIDC binding and the profile the same way, and
  the value reaches the job the same way. The placet identity is unlocked
  also when every requested secret is local, since its key signs the payload.
- `deliver --tag` follows a release for up to `--follow-timeout` and keeps
  the identity and the passphrases unlocked for up to `--keep-unlocked`
  (default 30 minutes) after they were entered, then forgets them; a later
  job asks again. Within that time, a program that can read the process's
  memory could get them. A passphrase opens the whole vault behind it, so
  keep a project's release secrets in a vault of their own.

- The approval at the start of `deliver --tag` covers profiles, for one tag
  and commit, not single runs. Runs that someone starts by hand
  (`workflow_dispatch`) after it are skipped: the code is the tagged one, but
  whoever starts a run chooses its inputs. Runs started by hand before are
  listed for the approval.

## What placet relies on

- **GitHub** for the identity of runs and jobs (OIDC tokens, the jobs API),
  for Environment approvals, and for rulesets. A compromise of GitHub's OIDC
  signing keys would let an attacker obtain secrets during a release.
- **The maintainers' machines.** A compromised machine exposes that
  maintainer's identity once the passphrase is entered, and with it the
  vault, and whatever the local vault commands can read.
- **Repository settings** that placet does not control: rulesets for the
  release refs, an Environment, CODEOWNERS for `.placet/` (see the
  [guide](guide.md#8-repository-settings)).

## Known limitations

- **The maintainer list is not signed.** Someone who can change
  `.placet/maintainers` could add their own keys, so that a later `vault
  add` or `rekey` encrypts to them and their signatures are accepted. Until
  list changes are authenticated, protect `.placet/` with CODEOWNERS and
  required reviews, compare keys with new maintainers over a second channel,
  and run `placet maintainers check`.
- **The maintainer list is read at the run's commit.** A delivery is
  signed by whoever is a maintainer in `.placet/maintainers` of the commit
  the run started from. Someone who could change that file on a protected
  release ref could add their own key; this is the same limitation as above,
  and why protected refs are required by default.
- **Older vault entries can be restored.** An entry's signature covers its
  name, its signer and its value, not when it was written. Someone who can
  write to `.placet/vault/` could put back an older entry from the git
  history, validly signed, for example a credential that was rotated after
  a leak. Review changes to `.placet/vault/` like changes to the
  maintainers list (CODEOWNERS, required reviews), and revoke rotated
  credentials at their issuer rather than relying on the vault alone. A
  version counter or a signed list of all entries would need a new vault
  format.
- **Entries of older vault formats are caught late.** Entries of the first
  vault format carry no signature, those of the second no repository. deliver
  refuses both, and `vault rekey` asks before signing one for this
  repository. It names the entry, who signed it and for which repository,
  and the `git log` command that shows who committed it, but does not run
  it; check before answering yes. An entry of the second format may have
  been copied from another repository whose vault you can decrypt.
- **The repository is identified by owner and name.** After a rename or
  transfer, the entries are bound to the old name until a maintainer runs
  `vault rekey`, which asks about them, naming the old repository. Until
  then, someone who can create a repository under the old name could copy
  those entries into it. Soon after a rename, update your origin remote
  (placet takes the name from there) and run `vault rekey`.
- **deliver trusts your checkout.** It reads `.placet/delivery`,
  `.placet/maintainers` and `.placet/vault/` from the directory you run it
  in, not from the run's commit. That is intended: the run's commit is what
  a pull request could change, and your checkout can hold vault entries you
  have not committed. It also means that reviews and CODEOWNERS protect a
  delivery only as far as your checkout is the reviewed state: deliver from
  your own working copy of the default branch, never from a checkout of an
  unreviewed pull request.
- **The job's OIDC token is readable** by everyone who can read the run's
  artifacts (for a public repository: anyone signed in), for the token's
  lifetime of a few minutes. Its audience is bound to the job's ephemeral
  key (`placet:<sha256 of the recipient>`), so services that check the
  audience do not accept it; one that skips that check would.
- **Every step of the receiving job can request OIDC tokens of its own.**
  `receive` needs `id-token: write`, and GitHub grants that to the whole job,
  not to one step. So a build script or third-party action in it can request
  a token for any audience, carrying the job's repository, workflow, ref and
  environment. If a registry (trusted publishing) or a cloud provider trusts
  those, a compromised step can publish or log in there, also without any
  delivered secret. Actions may use the permission on purpose, too:
  `gradle/actions/setup-gradle` from v6.5.0 on logs in to Develocity when
  `develocity-url` is set without an access key, and passes the short-lived
  access token to the later steps. Placet cannot limit this; separate the
  jobs and their Environments (see the
  [guide](guide.md#8-repository-settings)).
- **Text secrets with bytes that are not valid UTF-8 are not masked**, like
  binary secrets.
- **Every step of the receiving job can read the secrets**, including build
  scripts and third-party actions. That is the same exposure as GitHub
  secrets today; the gain is that the secrets are absent at all other times
  and from all other jobs. Keep the job small.
- **Removed maintainers keep what they decrypted before**, including through
  the git history. Revoking access means rotating the secrets.
- **No encryption comes with a guarantee for decades.** No practical attack on
  the post-quantum keys is known today, but encrypted secrets in a public
  repository can be copied now and attacked at any later time: those of the
  vault in the git history, and the payload of every delivery, also with
  secrets from a local vault, during the minutes its ref exists (GitHub may
  keep the content after the ref is deleted). Replacing a secret
  limits that: what somebody decrypts later no longer works. See
  [Replacing secrets](guide.md#replacing-secrets). We follow the research, for
  example
  [Which "Post-Quantum"?](https://arxiv.org/abs/2612.50981) (a preprint from December
  2026 on password managers, which does not cover placet): a post-quantum key
  beside a classical one protects nothing, which is why placet refuses
  classical-only keys.
- **Binary secrets cannot be masked** in the job log. Never print a secret.
- **deliver writes to the repository with the maintainer's GitHub login**
  (a short-lived ref holding only ciphertext, deployment approvals).
- **Availability.** A maintainer must be online while the job waits; without
  a delivery the job times out without secrets.
- **macOS and Windows runners** have no memory-backed storage by default;
  the secrets are written to `RUNNER_TEMP` there (with a warning).

## Out of scope

- Hiding secrets from maintainers: maintainers can decrypt the vault.
- Attacks that require control over GitHub itself.
- Weak passphrases chosen by maintainers.
- The signature formats registries and stores require (PGP, APK, Apple
  codesign) stay classical as long as the receiving side requires them.
