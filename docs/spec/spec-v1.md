# Placet: Specification (draft v1)

Status: draft, 2026-12-11. Replaces the first draft, which is kept unchanged
in [spec-v0.md](spec-v0.md). Section 3 explains what changed and why. The
project was called release-it until v0.1.0 and was renamed to placet before
it became public (Latin "it pleases", the formal approving vote).

Statements marked **(unverified)** are assumptions that still need a source or
a test before code depends on them.

---

## 1. Problem

Releasing software means signing artifacts and uploading them to registries
and stores. Both steps need long-lived secrets: PGP keys, Android keystores,
Apple certificates, App Store Connect API keys, registry tokens. The usual
answer is to store them as GitHub Actions secrets. Then anyone who gets write
access to a workflow, or compromises a dependency of an approved job, can
exfiltrate them, and they stay there between releases.

Some registries remove the upload secret entirely with OIDC-based "trusted
publishing". Signing keys, Maven Central, the Apple stores, the Microsoft
Store and Google Play (without a cloud service account) are not covered by
that today.

## 2. Goals and non-goals

### Goals

1. **No release secrets stored in GitHub.** Not as repository or environment
   secrets, not as variables, not in plaintext anywhere in the repository.
2. **Ephemeral use on the runner is allowed.** A secret may be present on the
   runner for the duration of one approved job, and is removed explicitly at
   the end.
3. **Human approval per release.** A maintainer approves each release, and only
   an approved run can receive secrets.
4. **Post-quantum confidentiality for everything stored or transferred.**
   Encrypted secrets may be committed to a public repository and must not be
   a "harvest now, decrypt later" target.
5. **No external vault infrastructure.** No HashiCorp Vault, cloud KMS or
   hosted secret manager is required. (Targets may still use OIDC with a
   vendor where the vendor offers it.)
6. **One static Go binary** for maintainers and runners, no `gpg` or `age`
   installation needed.
7. **Several targets**: Maven Central, Android, Apple (iOS and macOS),
   Microsoft Store, Google Play, GitHub Releases.

### Non-goals

- **Protecting secrets from the approved job itself.** Every step of the job
  that receives a secret can read it, including build scripts and third-party
  actions. This is the same exposure as GitHub secrets today. The gain is that
  the secret is absent at all other times and from all other jobs.
- **Hiding secrets from maintainers.** Maintainers can decrypt the vault.
- **Replacing trusted publishing.** Where a registry accepts GitHub OIDC
  directly, use that and keep no secret at all.
- **Changing the signature formats** registries and stores require. Artifact
  signatures stay classical (PGP, APK, Apple codesign) as long as the
  receiving side requires them.

## 3. How we got here (v0 to v1)

The first draft ([spec-v0.md](spec-v0.md)) took its idea from the
Bintray and Keybase era: CI builds unsigned artifacts, maintainers sign them
on their own machines, and no private key ever enters CI. Its main points:

- One shared project PGP key, encrypted with age to the maintainers' GitHub
  SSH public keys (`https://github.com/<user>.keys`), committed as
  `signing-key.age`. Maintainers need no extra key setup.
- The maintainer's CLI downloads the unsigned bundle, signs locally with
  detached `.asc` signatures, and uploads the signatures.
- For registries without OIDC, the runner creates an ephemeral age keypair,
  and the maintainer sends a short-lived registry token encrypted to it.
- First target: Gradle to Maven Central.

These findings changed the design:

1. **Laptop-side signing only fits detached signatures.** Maven needs
   detached `.asc` files, which fits. Android (APK, AAB), iOS and macOS embed
   the signature in the artifact, and the build tools sign during or right
   after the build, often on a specific OS (Xcode on macOS for iOS). Signing on
   the laptop would mean re-signing there with the platform tools, on the
   maintainer's OS. The real requirement turned out to be "secrets are not
   *stored* in GitHub", and ephemeral use on the runner is acceptable. So
   signing stays where the build tools are, in CI, and the tool's job becomes
   **delivering secrets into an approved run**.
2. **SSH keys are not post-quantum.** age v1.4.0 deprecates SSH recipients,
   because SSH keys are not post-quantum, and announces that later versions
   will refuse to encrypt to non-PQ keys
   ([age README](https://github.com/FiloSottile/age)). OpenSSH has
   post-quantum key exchange for transport only, no post-quantum key types yet
   ([openssh.org/pq.html](https://www.openssh.org/pq.html)). A vault committed
   to a public repository is exactly what a "harvest now, decrypt later"
   attacker collects. So GitHub SSH keys can no longer be the maintainers'
   encryption keys, and each maintainer creates a post-quantum age identity
   once.
3. **The ephemeral key cannot survive between jobs.** v0 noted that separate
   jobs run on separate machines. In v1 the keypair is created by the job that
   needs the secrets, after the Environment approval, so nothing has to
   persist.
4. **The runner's public key needs proof of origin.** Anyone with write
   access could otherwise publish their own key and receive the secrets. v1
   binds the key to the run with a GitHub OIDC ID token (section 6.3). The
   same trick is used by OpenPubkey (section 4).
5. **Maven Central tokens can expire, but nothing else.** Central Portal user
   tokens can get an expiration when created in the portal UI. The docs
   mention no scoping, no API to create tokens, and no OIDC or trusted
   publishing
   ([generate-portal-token](https://central.sonatype.org/publish/generate-portal-token/),
   [publish-portal-api](https://central.sonatype.org/publish/publish-portal-api/)).
   Delivering the token to the run is still worthwhile.

What stays from v0: age, maintainers approving each release through a GitHub
Environment, the ephemeral runner keypair, a single Go binary, and
piggybacking on the maintainer's `gh` login.

## 4. Prior art

Researched 2026-12-11. Each entry covers part of the problem; none covers PGP,
Android and Apple signing plus store credentials without external
infrastructure.

| Approach | What it solves | Why it does not cover this problem |
|---|---|---|
| Trusted publishing (PyPI, npm, NuGet; crates.io and RubyGems **(unverified)**) | Upload without a stored token, via GitHub OIDC | Not offered by Maven Central, the Apple stores, the Microsoft Store or Google Play. Does not sign. |
| Sigstore (cosign, Fulcio), GitHub artifact attestations, SLSA provenance | Keyless signatures and provenance tied to the workflow identity | Do not produce PGP, APK or Apple signatures. Maven Central validates Sigstore bundles but still requires PGP ([announcement](https://central.sonatype.org/news/20250128_sigstore_signature_validation_via_portal/)). |
| Azure Artifact Signing (formerly Trusted Signing), SignPath Foundation | Keys stay in the vendor's HSM, OIDC or origin verification, per-release approval (SignPath) | Windows Authenticode signing. Not PGP, Android or Apple. |
| Cloud KMS signing via workload identity federation | No key material on the runner | Needs cloud infrastructure. apksigner can use PKCS#11 keystores ([apksigner docs](https://developer.android.com/tools/apksigner)); PGP and Apple codesign with cloud KMS keys are impractical **(unverified)**. |
| Secret managers with GitHub OIDC (HashiCorp Vault JWT auth, 1Password, Infisical and others) | Secrets released to runs that match OIDC claims, such as the environment | External vault infrastructure or a hosted service, which goal 5 excludes. |
| fastlane match, SOPS, git-crypt | Encrypted secrets in git | CI still needs a long-lived decryption key or passphrase. |
| [OpenSesam](https://opensesam.org/) (`sesam`, added 2026-12-22) | Encrypted secrets in git for teams: age (post-quantum optional), hybrid signatures, a signed audit log | CI uses a long-lived age or SSH identity of its own ([FAQ](https://opensesam.org/docs/faq.html)). Its documentation describes no approval per run and no OIDC binding. |
| Bintray and Keybase era (vendor-held keys, out-of-band signing) | Inspiration for v0 | Bintray shut down in 2021. |
| [OpenPubkey](https://github.com/openpubkey/openpubkey) | Binds a workload's public key to a GitHub OIDC ID token through the `aud` claim | Binds signing keys and delivers no secrets. placet uses the same binding idea for an encryption key (section 6.3). |

No maintained tool was found that delivers secrets from a maintainer into an
approved, running CI job through an ephemeral key bound to that run.

Product and project names in this document are trademarks or names of their
respective owners. They are mentioned only to identify and compare
approaches; placet is not affiliated with or endorsed by any of them.

## 5. Architecture

### 5.1 Roles

- **Maintainer**: runs `placet` locally, approves releases, holds a
  post-quantum age identity.
- **Runner**: a GitHub Actions job that declares an Environment, runs
  `placet receive`, uses the secrets, and runs `placet cleanup`.
- **GitHub**: issues OIDC ID tokens, enforces Environment approval, and
  carries the exchanged public key and ciphertext. It never sees plaintext.

### 5.2 Where secrets come from (maintainer side)

Delivery does not care where the maintainer's CLI gets a secret from. Two
kinds of vaults:

- **Repository vault** (`.placet/vault/`, committed): secrets encrypted with
  age to the post-quantum recipients of all maintainers and signed (section
  6.1). Any maintainer can release without passing secrets around. Needed as
  soon as more than one person releases. It is the default.
- **Local vaults**, defined by each maintainer in a file of their own, in
  the user's configuration directory (`placet/repos/<owner>/<repo>/vaults`,
  or the file named by `PLACET_VAULTS`), never in the working tree. placet never
  writes a secret there; `vault add --to` only edits the commands in the file.
  The one type so far is `command`: the secret is the
  standard output of a command line (for example the PwdMgr CLI reading a
  KeePass `.kdbx` database),
  split like a POSIX shell would (on Windows the backslash is an ordinary
  character) but run without a shell, with only a leading `~` expanded. Nothing is committed, so there is no ciphertext to harvest.
  Enough for a project with a single releasing maintainer.

The local vaults file has a format version (`format: 1`) and blocks
`[vault <name>]` with `type: command`, an optional `passphrase: <prompt>`
and `secret <name>: <command line>` lines. If a vault has a passphrase,
placet asks for it at most once per run, only when a requested secret comes
from that vault, writes it and a newline to the standard input of each of the
vault's commands, and wipes it at the end, or when one of the vault's
commands fails, so that a wrong answer is asked for again; otherwise the command inherits
the terminal. Standard output is the value, unchanged and size limited, and
never logged; standard error goes to the maintainer; a non-zero exit aborts
the delivery. There is no time limit; the maintainer stops a command with
Ctrl-C. If the repository (owner and name) cannot be determined, local vaults
are skipped, with a hint on standard error if the user has any.

Rules for `deliver`:

- The commands run only after the maintainer confirmed the delivery. The
  placet identity is unlocked also when every requested secret comes from a
  local vault, since its key signs the payload.
- A secret name that exists in more than one vault is refused before
  anything runs, so `deliver` never sends a different value silently.
- The signatures and the maintainer list apply to the repository vault
  only. A local vault is protected by the tool behind it.

The repository vault is optional: a project can start with local vaults and
add repository vault entries when a second maintainer joins (section 10).

### 5.3 Release flow

1. **Trigger.** A tag or a manual dispatch starts the release workflow.
   Jobs that need no secrets (build, test, unsigned packaging) run as usual.
2. **Approval.** The job that needs secrets declares
   `environment: <name>`. With required reviewers on the Environment, GitHub
   holds the job until a maintainer approves, and
   `placet deliver --run <id>` can approve the pending deployment itself.
   Without them (required reviewers on private repositories depend on the
   GitHub plan), the job starts right away and waits for a delivery: running
   `deliver` is then the approval, since no secret reaches the job without
   it. The `environment` claim is in the OIDC token either way.
3. **Runner key.** The job starts and runs the `receive` composite action
   (section 7), which:
   - creates a post-quantum age keypair (`placet receive prepare`),
   - requests an OIDC ID token with
     `aud = "placet:" + sha256(recipient)`,
   - uploads the recipient and the ID token as a workflow artifact,
   - waits for the encrypted payload with a timeout
     (`placet receive wait`).
4. **Delivery.** `placet deliver` on the maintainer's machine:
   - waits for the recipient and ID token of that run,
   - verifies the token (section 6.3),
   - collects the secrets the workflow asks for, from the vault or local
     sources,
   - encrypts them into one payload to the runner's recipient,
   - publishes the payload on the exchange channel.
   - signs the payload with the maintainer's hybrid signing key, inside
     the encryption (from request format 2, see section 7),
5. **Use.** The runner decrypts the payload, checks the signature against
   `.placet/maintainers` at the run's commit, masks every value in the log,
   writes the secrets to a memory-backed location with owner-only permissions,
   and exports their paths. The following steps sign and upload.
6. **Cleanup.** `placet cleanup` in an `if: always()` step deletes the
   secret files, the ephemeral key, and the keychain or keystore copies the
   job created. `deliver` deletes the payload ref after the acknowledgement;
   the request and acknowledgement artifacts expire after a day.


### 5.4 Delivery profiles

`.placet/delivery` (committed, reviewed through CODEOWNERS) says which
job may receive which secrets. `deliver` looks up the profile for the run's
workflow file and the requesting job, checks the token's environment and ref
against it, and refuses any secret the profile does not list.

```
format: 1

[android]
workflow:    .github/workflows/release.yml
job:         sign
environment: release
ref:         refs/tags/v*
secrets:     android-keystore android-keystore-password
```

`ref` and `secrets` take several values and may be repeated. `job` is a
pattern for the job's name as GitHub shows it (the job ID or its `name:`,
with matrix values in parentheses): `*` matches any text, so `sign (*)`
covers every leg of a matrix job. A job that fits several profiles is
refused. `protected-ref: false` allows refs without branch or tag
protection; by default the token's `ref_protected` claim must be `true`.

The job uses the actions from this repository:

```yaml
jobs:
  sign:
    runs-on: ubuntu-latest
    environment: release
    permissions:
      contents: read
      id-token: write
    steps:
      - id: secrets
        uses: gesellix/placet/receive@<sha> # <version>
        with:
          secrets: android-keystore android-keystore-password
      - run: ./gradlew bundleRelease   # reads files from steps.secrets.outputs.secrets-dir
      - if: always()
        uses: gesellix/placet/cleanup@<sha> # <version>
        with:
          dir: ${{ steps.secrets.outputs.dir }}
```

The `receive` action installs the placet release that its commit names
(section 7.1); `version:` chooses another recorded release, or `source` to
build from the action's source at the pinned commit.
[`.github/workflows/delivery-test.yml`](../../.github/workflows/delivery-test.yml)
is a complete example that runs a delivery of two dummy secrets.

## 6. Cryptography and trust

### 6.1 Algorithms

- age v1.4 or newer, hybrid post-quantum recipients only (`age1pq1…`,
  ML-KEM-768 + X25519, `filippo.io/age` `HybridRecipient` and
  `HybridIdentity`). No X25519-only, SSH or plugin recipients. age itself
  allows a post-quantum recipient only together with other post-quantum
  recipients.
- Maintainer signatures (vault entries) are hybrid: Ed25519 together with
  ML-DSA-65 (FIPS 204), both from the Go standard library (`crypto/ed25519`,
  `crypto/mldsa`). A signature is valid only if both parts verify, the same
  reasoning as age's hybrid recipients. Each use has its own context string.
- Artifact signatures stay what registries require. PGP signatures will be
  made with `github.com/ProtonMail/gopenpgp/v3` where placet signs itself
  (planned with the Maven Central target, not implemented yet).

### 6.2 Maintainer identities

- `placet keygen` creates an identity with two keys: a post-quantum age
  key to decrypt, and a hybrid signing key (section 6.1) to sign vault
  entries. Both are stored in one passphrase-encrypted file (age scrypt,
  symmetric and therefore not weakened by quantum computers in a practical
  sense); the OS keychain is an open question (section 14).
- No age identity is known so far that keeps its post-quantum key in
  hardware. [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey)
  has a hybrid type (ML-KEM-768 and P-256), but only the P-256 key stays in
  the YubiKey's protected storage: the ML-KEM seed can be extracted, and the
  touch policy does not protect it (its README, checked 2026-12-22).
- The repository lists the maintainers in `.placet/maintainers`: GitHub
  login, age recipient and signing key per line. Changes go through a reviewed pull
  request; a CODEOWNERS entry for `.placet/` is recommended.
- `placet maintainers add/remove` updates the list and re-encrypts the
  vault. It can cross-check that each listed login has `maintain` or `admin`
  permission on the repository.

### 6.3 Binding the runner key to the run

The GitHub OIDC ID token lets the workload choose the audience, and the
token carries claims about the run
([GitHub docs](https://docs.github.com/en/actions/reference/security/oidc)).
The runner requests it with
`aud = "placet:" + hex(sha256(recipient))`. `placet deliver`
accepts the recipient only if:

- the token signature verifies against GitHub's JWKS, and `iss` is
  `https://token.actions.githubusercontent.com`,
- `aud` matches the hash of the published recipient,
- `repository_id` matches the repository (IDs, not names, so a renamed or
  recreated repository does not match),
- `run_id` and `run_attempt` match the run the maintainer delivers to,
- `check_run_id` names the job: it matches the request's artifact name, and
  the API reports that job as in progress in this run and attempt. The
  profile is chosen by that job's name from the API, never by a name the
  runner states, so one job cannot ask for another job's secrets,
- `environment` matches the configured Environment,
- `workflow_ref` or `job_workflow_ref` matches the configured workflow file,
  `ref` is the expected tag or branch, and `ref_type` fits it,
- `ref_protected` is `true`, unless the profile says `protected-ref: false`,
- the token is not expired, **or** the GitHub API reports this run and
  attempt as still in progress (see below).

The tokens are valid for 5 minutes (`exp - iat` = 300 s, observed in the
spike), and a maintainer may come later than that. An expired token is
accepted while its run and attempt are still in progress. Expiry protects
against reusing a stolen token; here a token only states that a run holds a
public key, and the matching private key never leaves that run. Whoever
reuses the token cannot decrypt what is sent to that key. A fresh token per
few minutes would avoid the exception, but the composite action (section 7)
uploads the request once.

`workflow_sha` names the exact commit of the workflow; `deliver` shows it.

The token signature is classical (RS256). That is acceptable: forging it
requires breaking GitHub's signing key while the run waits, and there is
nothing stored for later decryption. Confidentiality comes from the
post-quantum age recipient.

The payload also carries the run ID, attempt and check run ID it was made
for, and the runner rejects a payload for another job.

## 7. Exchange channel

The runner publishes its recipient and ID token, the maintainer publishes
the payload, each with the credentials they already have: the job's
`GITHUB_TOKEN`, and the maintainer's `gh` login. The main criterion is what
the receiving job must be allowed to do, since it holds the secrets.

**Decided (spike, 2026-12-12): split by direction.**

- **Runner to maintainer: a workflow artifact**
  (`placet-request-<check_run_id>`). The check run ID is unique per job,
  matrix leg and attempt, so matrix legs do not collide.
  Uploading needs no repository permission. The maintainer downloads it
  through the REST API while the run is still in progress (observed: one
  second after the upload).
- **Maintainer to runner: a temporary ref pointing at a blob**,
  `refs/placet/<run_id>-<run_attempt>-<check_run_id>`, written through the REST
  API with the maintainer's `gh` login. The API accepts a ref to a blob
  directly, no commit needed. The job reads it with `contents: read`.
- **Acknowledgement and cleanup:** the runner uploads a second artifact
  after reading the payload, and `deliver` then deletes the ref. The job
  needs no write permission at all: `contents: read` and `id-token: write`.

The CLI cannot upload artifacts: the `gh` CLI only downloads them, and the
REST API has no upload. Uploading works only from inside a job, through the
internal runtime API behind `actions/upload-artifact`. So `receive` is a
**composite action** with three steps: `placet receive prepare` (key and
token), `actions/upload-artifact` (the request), `placet receive wait`
(payload). Between the first and the last step the ephemeral private key is
kept in a `0600` file in memory-backed storage (section 8), where the
delivered secrets go next anyway. Reimplementing the internal artifact API in
Go would keep the key in one process, but depend on an undocumented API.

Rejected alternatives:

| Channel | Why not |
|---|---|
| Draft release assets | The job needs `contents: write` (read-only tokens cannot see drafts); needs a release |
| A ref for the request as well | The job needs `contents: write`: a compromised signing step could push branches and tags |
| Issue comments for the request | Needs `issues: write` and a dedicated issue; acceptable, but more GitHub mechanics |
| A live connection (VPN, SSH relay, rendezvous server) | Both ends are behind NAT, so it needs a relay service, a new party to trust and to depend on |

Everything exchanged is either public by nature (recipient, ID token) or
encrypted to the runner's ephemeral post-quantum key. The payload ref is
visible to everyone who can read the repository until it is deleted.

**Authenticating the payload (request, payload and acknowledgement format
2, decided 2026-12-13).** Encryption alone does not show who wrote the
payload: the recipient and the binding are public in the request, and
anyone who can create refs (a collaborator, or another job with
`contents: write`) could publish a payload of their own before the
maintainer does. So:

- The payload carries the repository, the runner's recipient, a random
  nonce and the signer's login, and a hybrid signature (section 6.1) of its
  header and body, inside the encryption.
- The runner verifies it against `<config-dir>/maintainers` at `GITHUB_SHA`,
  read through the contents API with the job's `contents: read`, and from
  request format 2 accepts no unsigned payload.
- The acknowledgement echoes the nonce, which only the runner can read, so
  an acknowledgement uploaded by another job does not count; deliver
  ignores it and keeps waiting.
- Each of the three formats has its own version. The runner states its
  request format; the maintainer answers with the highest payload format
  both understand, so a maintainer with a newer placet still serves a job
  pinned to an older `receive` (unsigned, with a warning). A runner never
  answers below its own request format.

### 7.1 Releases and the actions

A pinned action should run a fixed, verifiable binary, without a Go
toolchain on the runner and without trusting whatever the release page
holds at the time.

- Release binaries (Linux, macOS, Windows; amd64 and arm64) are built
  reproducibly: `-trimpath`, no VCS stamp, no build ID, `CGO_ENABLED=0`,
  the Go version of `go.mod`. `tools/release` does the build, so a
  maintainer's machine and the release workflow run the same code. It builds
  a `git archive` export of HEAD, so a dirty working tree does not change
  the result.
- Before tagging, a maintainer records the SHA-256 checksums of the version
  in `setup/releases.json` (`make release-record VERSION=vX.Y.Z`, in the
  pinned Go image), commits them and tags that commit. The release workflow
  builds the tag again and publishes only if every binary matches; it adds
  a build provenance attestation.
- `setup` (a dependency-free Node action) installs a binary of a recorded
  release and checks it against the checksums committed next to it.
  `receive` uses it through `$/setup`, which resolves to this repository at
  the commit the calling workflow pinned. Pinning `receive` to a SHA
  therefore pins the binary as well: a changed asset on the release page is
  refused.
- `version:` overrides the default with any release recorded at that commit
  (older ones included; newer ones need a newer action pin), or `source`.
  Entries in `releases.json` are only ever added.

## 8. Runner hygiene

- Secrets live in memory-backed storage: `/dev/shm` on Linux. On macOS
  runners: a RAM disk or `RUNNER_TEMP`, to decide.
- Files are created with mode `0600` in a directory with mode `0700`. This
  includes the ephemeral private key between `receive prepare` and
  `receive wait` (section 7).
- The receiving job needs only `contents: read` and `id-token: write`.
- Every secret value is registered with `::add-mask::` before use. GitHub
  masks its own secrets automatically; delivered secrets are not masked
  unless placet does it.
- Secret paths are exported only to the steps that need them; the workflow
  examples pass them per step, never job-wide.
- `placet cleanup` runs in an `if: always()` step. Hosted runners are
  discarded after the job, which is the actual guarantee; explicit cleanup
  covers mistakes and self-hosted runners.
- Actions in the receiving job are pinned to commit SHAs, and network tools
  are installed before secrets are received.

## 9. Targets

A target describes which secrets a job needs and, optionally, provides
helper commands. First version: targets are documented workflow recipes plus
named secret sets; Go code only where placet does the work itself.

| Target | Secrets delivered | Notes |
|---|---|---|
| Maven Central | PGP key, Central Portal user token (created with an expiry) | Signing with gopenpgp, in CI or later on the maintainer's machine (detached signatures allow both). |
| Android | Keystore, its password | Signs during the build or with apksigner afterwards. |
| Apple (iOS, macOS) | Distribution or Developer ID certificate (P12) and password, provisioning profile, App Store Connect API key | App Store Connect JWTs are valid for at most 20 minutes ([Apple docs](https://developer.apple.com/documentation/appstoreconnectapi/generating-tokens-for-api-requests)); notarization can take longer, so the API key itself is delivered. macOS runner storage is open (section 8). |
| Microsoft Store | Entra client secret (if automated) | The Store signs the package, no signing key needed. Federated credentials instead of a secret: documented for Entra in general, not for the Store submission tooling **(unverified)**. |
| Google Play | Upload keystore and password; service account key only if workload identity federation does not work | Workload identity federation with service account impersonation is common practice **(unverified)**; then no upload credential is delivered. |
| GitHub Releases | None | Uses the job's `GITHUB_TOKEN`. |

## 10. Migration and setup

Two situations matter: a fresh project, and a project that already keeps its
release secrets in GitHub. The mechanisms for both, and for changing
placet's own formats, must exist and be tested before the first public
release.

### 10.1 Fresh project

1. Each maintainer runs `placet keygen`.
2. `placet init` creates `.placet/` with the maintainer list; the
   maintainer adds `.placet/delivery` with one profile per receiving job
   (section 5.4).
3. Optionally `placet vault add <name>` for each secret, or configure
   local sources.
4. Add the `receive` action and the `cleanup` step to the workflow, and set
   required reviewers on the Environment where the GitHub plan offers them.

### 10.2 Existing project with GitHub secrets

GitHub secrets cannot be read back, so they are re-added from the original
files:

1. Set up as in 10.1, adding each secret from its original file.
2. Switch one job at a time to `placet receive`.
3. Run a release (or a dry run) and check the result.
4. Delete the GitHub secrets of that job. Until then the old path keeps
   working, so the switch can be reverted.

### 10.3 placet's own formats

- The identity, the maintainer list, the vault entries, the delivery
  profiles, the local vaults file, the request, the payload and the acknowledgement each carry a
  format version.
- Newer versions of placet read older formats, and `placet vault
  rekey` rewrites the vault in the current format (also needed after changing
  algorithms or after removing a maintainer).
- Tests keep fixtures of every format version
  (`internal/compat/testdata/<format>/<version>/`), never rewritten.

The first migration is the move to signed vault entries (format 2 of
identity, maintainer list and vault entries):

1. Each maintainer runs `placet keygen --upgrade`. It adds a signing key
   and keeps the age key, so nothing needs re-encryption; the old files stay
   as `*.v1`.
2. Each maintainer updates their entry:
   `placet maintainers add --replace <login> $(placet recipient)`.
   A maintainer without a signing key keeps decrypting, but cannot write
   secrets.
3. One maintainer runs `placet vault rekey`. Format 1 entries are
   unsigned; rekey lists them and asks whether the maintainer vouches for
   them before signing them. Until then `vault verify` and `deliver` refuse
   them, since anyone with write access could have planted an unsigned
   entry.

The second migration binds vault entries to the repository (format 3 of
vault entries): the signed header gains a `repository: <owner>/<name>`
line. `deliver` and `vault verify` refuse format 2 entries, since one may
have been copied from another repository that shares a maintainer. One
maintainer runs `placet vault rekey`, which lists them with their signer
and asks whether the maintainer vouches for them, like format 1 entries.

### 10.4 From local sources to a team vault

`placet vault add` takes a secret from a file or standard input, so moving
to the repository vault is one command per secret, followed by adding the
other maintainers; `vault add <name> --from <local vault>` takes the value
from a local vault's command. Remove the entry from the local vaults file afterwards:
a name in both vaults is refused (section 5.2).

## 11. Risks and limits

- **Removed maintainers keep what they decrypted.** Revoking access means
  rotating the secrets, not only re-encrypting the vault.
- **The payload is signed by a maintainer of the run's commit.** The
  runner trusts `.placet/maintainers` as of `GITHUB_SHA`, so the protection
  of release refs (rulesets, `protected-ref`) also protects which signers a
  release job accepts.
- **Vault entries are signed, the maintainer list is not.** age encrypts to
  public keys and does not prove who encrypted, so each vault entry carries
  the signer's login and signature inside the encryption, and reading checks
  them against the maintainer list (section 6.1). Someone who can change the
  repository cannot plant an entry, but could change the maintainer list
  itself: add their own keys, so that a later `vault add` or `rekey`
  encrypts to them and accepts their signatures. Reviewed pull requests, a
  CODEOWNERS entry for `.placet/` and `maintainers check` (GitHub role
  per login) are the protection for now. Each entry also carries its name,
  so a file renamed to another secret's name is rejected, and (from vault
  format 3) the repository as owner/name, so an entry copied from another
  repository's vault is rejected, also when one maintainer signed both.
  owner/name rather than GitHub's numeric ID keeps writing entries offline;
  after a rename or transfer, `vault rekey` binds the entries to the new
  name, after asking.
- **deliver reads `.placet/` from the maintainer's checkout**, not from the
  run's commit, which a pull request could change. This is intended, and
  lets a maintainer deliver vault entries that are not committed. Reviews
  therefore protect a delivery only as far as the maintainer's checkout is
  the reviewed state; delivering from a checkout of an unreviewed branch
  brings that branch's profiles, maintainers and vault entries.
- **A compromised step in the receiving job** can read the secrets during
  that run (non-goal, section 2). Keep that job small.
- **GitHub is the root of trust** for approval and run identity (OIDC). A
  compromise of GitHub's OIDC signing keys would let an attacker obtain
  secrets during a release.
- **A compromised maintainer machine** exposes the maintainer's identity and,
  with it, the vault.
- **Availability.** A maintainer must be online while the job waits for the
  payload. The job times out and fails without secrets otherwise.
- **`deliver` writes to the repository with the maintainer's `gh` login**
  (creating and deleting the payload ref, approving deployments). That is an
  API write over HTTPS, independent of how the maintainer pushes code. The
  ref holds only ciphertext and lives for the duration of one delivery.
- **Without required reviewers** (private repositories on some GitHub plans),
  every run of the workflow starts the receiving job, which waits until its
  timeout if nobody delivers. The approval is the delivery itself.

## 12. CLI (draft)

| Command | Side | Purpose |
|---|---|---|
| `keygen [--upgrade]` | maintainer | Create an identity (age key and signing key), or add a signing key to an old one |
| `recipient` | maintainer | Print the public keys |
| `init [--login <login>]` | maintainer | Create `.placet/` |
| `maintainers add [--replace]/remove [--yes]/list [--json]/check [--repo]` | maintainer | Edit the maintainer list, re-encrypt the vault |
| `profiles check [--repo]` | maintainer | Check the delivery profiles against the workflow files, the Environments and the vaults |
| `settings check/plan [--repo]` | maintainer (admin) | Compare the repository's settings with what the profiles need: `check` exits with 1 on problems, also when a required setting cannot be read; `plan` shows what to change. Both only read |
| `settings apply [--repo] [--yes]` | maintainer (admin) | Show the plan, ask, create or tighten those settings, and check again. Never removes or loosens a rule; stops if a required setting cannot be read |
| `vault add/remove [--yes]/list [--json]/verify/rekey` | maintainer | Edit the repository vault (`add --to <local vault> -- <command>` edits the local vaults file instead); entries are signed for the repository, rekey vouches for entries that are not. `list` and `verify` also cover the local vaults and show where each entry comes from (`verify` runs their commands and prints only sizes) |
| `deliver [--run <id> \| --tag <tag>] [--yes] [--repo] [--timeout] [--interval] [--follow-timeout] [--keep-unlocked]` | maintainer | Approve (if required), verify the runner key against the profile, send the payload, delete the ref; with `--tag`, for every job of every run of the tag's commit after one approval, except runs started by hand after it |
| `receive prepare` | runner | Create the key, request the ID token, write the request for upload |
| `receive wait [--config-dir] [--interval]` | runner | Wait for the payload, check it, write the secrets, mask, acknowledge |
| `cleanup --work-dir <dir>` | runner | Remove secrets and the ephemeral key |

On the runner, `receive prepare` and `receive wait` are wrapped in a
composite action together with `actions/upload-artifact` (section 7).

Go module `github.com/gesellix/placet`, `cobra` for the CLI,
`github.com/cli/go-gh/v2` for GitHub access with the maintainer's `gh` login.

## 13. Iteration plan

1. Core: module, maintainer identities, vault, `keygen`, `init`,
   `maintainers`, `vault`. Unit tests without network.
2. Delivery: `receive`, `deliver`, `cleanup`, OIDC verification, exchange
   channel, a reusable workflow snippet.
3. First real use: an Android release job (Linux runner, keystore and
   password).
4. Apple jobs (iOS, macOS).
5. Maven Central (PGP signing, Central Portal token).
6. Research: OIDC for Google Play and the Microsoft Store.

## 14. Open questions

- Storage of maintainer identities: passphrase file, OS keychain, or both.
- macOS runner storage for secrets (section 8).
- Local vaults: passing the passphrase on a file descriptor instead of
  standard input, for tools that read it only from there.
- Local vaults: a user-wide include file, so that a database shared by
  several repositories is described once instead of in each repository's
  file.
- Local vaults: an explicit override for a name that exists in two vaults,
  instead of refusing it.
