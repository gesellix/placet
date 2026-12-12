# Project Specification: Zero-Secret Release Broker (Go CLI + GitHub Actions)

## 1. Context & Problem Statement
* **Origin:** Inspired by the classic Bintray/Keybase release pattern where CI builds unsigned artifacts and maintainers review/sign out-of-band without ever storing GPG private keys or long-lived registry credentials in GitHub Secrets.
* **Core Goal:** Enable a team of maintainers to trigger, review, sign, and approve releases to artifact registries (starting with **Gradle -> Maven Central Portal**, extensible to Go/GitHub Releases and future targets) with:
  * **Zero long-lived secrets in GitHub** (no static GPG keys or static registry tokens in Repository/Environment Secrets).
  * **Zero external vault infrastructure** (no HashiCorp Vault, AWS Secrets Manager, or Keybase servers).
  * **Zero per-maintainer GPG setup** (maintainers authenticate and unlock signing material using only their existing GitHub SSH keys).
  * **Low operational complexity** (single cross-platform Go binary + native GitHub Actions Environments).

---

## 2. Functional & Security Requirements

### Security & Key Management
1. **No Private Keys in CI:** The project's PGP signing private key never enters GitHub Actions.
2. **SSH-Unlocked Shared Signing Vault (`signing-key.age`):**
   * One shared project PGP private key is encrypted using `age` (`filippo.io/age/agessh`) against authorized maintainers' GitHub SSH public keys (`https://github.com/<username>.keys`).
   * The encrypted `signing-key.age` file can be safely committed to the repository (e.g., `.github/release/signing-key.age`).
   * At release time, the Go CLI decrypts `signing-key.age` **strictly in memory** via the maintainer's local `ssh-agent` (`SSH_AUTH_SOCK`, supporting YubiKey/1Password/Keychain) or `~/.ssh/id_ed25519` / `~/.ssh/id_rsa`.
3. **Ephemeral Runner Keypair for Registry Secrets:**
   * For registries lacking GitHub OIDC (such as **Sonatype Maven Central Portal**), the CI runner generates a one-time `age` keypair in RAM (`/dev/shm/ephemeral.key`) and exposes only the public key.
   * The maintainer's Go CLI prompts for a short-lived/temporary registry token (`user:pass`), encrypts it with the runner's ephemeral public key (`secret.age`), and attaches it to the release staging area.
   * Once approved/resumed, the runner decrypts `secret.age` in RAM, uploads the bundle, and exits (wiping RAM).
4. **Team Membership & Authorization:**
   * **Syncing Vault Access:** A `sync-team` command fetches authorized maintainers from the GitHub API (repo collaborators with `maintain`/`admin` roles or a configured GitHub Team), retrieves their SSH public keys from GitHub, and re-encrypts `signing-key.age`.
   * **Approval Enforcement:** Workflow execution is gated by a **GitHub Environment** (`release-production`) with Required Reviewers enabled (or single-job pause action when sharing `/dev/shm` memory).

### Architecture & Extensibility
1. **Cross-Platform Go CLI:** Distributed as a single static binary (`go install` / GoReleaser). Uses `github.com/cli/go-gh/v2` to piggyback on the maintainer's existing `gh auth login` session.
2. **Pure-Go Cryptography:** Uses `filippo.io/age` (encryption) and `github.com/ProtonMail/gopenpgp/v3` (detached `.asc` PGP signatures) so maintainers do not need `gpg` or `age` CLIs installed locally.
3. **Modular Package Layout (No Heavy Plugin System):**
   * `internal/core`: Generic GitHub API interactions (downloading artifacts, draft release staging, approving pending deployments), SSH-based vault encryption/decryption, PGP signing, and ephemeral token encryption.
   * `internal/target`: Lightweight Go `Target` interface for registry-specific rules (which files to sign, whether a one-time registry secret is needed).

---

## 3. Proposed Architecture & Data Flow

### Repository Layout
```text
release-broker/
├── cmd/release-broker/
│   └── main.go                  # CLI commands: init, sync-team, sign
├── internal/
│   ├── core/
│   │   ├── github.go            # go-gh client: fetch run/draft release, upload assets, approve deployment
│   │   ├── vault.go             # SSH key discovery + age encrypt/decrypt of PGP key in memory
│   │   ├── signer.go            # Pure-Go detached armored PGP signing (.asc)
│   │   └── bundle.go            # Zip extraction, checksum display, signature zip packing
│   └── target/
│       ├── target.go            # Target interface
│       ├── mavencentral.go      # Iteration 1: Signs .jar/.pom/.module, prompts for Sonatype token
│       └── githubrelease.go     # Iteration 2: Signs checksums.txt, no secret prompt (uses GITHUB_TOKEN)
├── workflows/
│   └── reusable-release.yml     # Reference GitHub Actions workflow (Build -> Pause -> Publish)
├── go.mod
└── go.sum
```

### Target Interface (`internal/target/target.go`)
```go
package target

type Target interface {
	Name() string
	ShouldSign(relPath string) bool
	PromptSecret() ([]byte, error)
}
```

### End-to-End Release Sequence (Iteration 1: Gradle -> Maven Central)
1. **Prepare Phase (CI):**
   * Runs `./gradlew publishAllPublicationsToStagingRepository` (outputs to `build/staging-deploy`).
   * Zips `build/staging-deploy` -> `unsigned-bundle.zip`.
   * Generates an ephemeral `age` keypair in `/dev/shm/ephemeral.key`, saving the public key to `ephemeral.pub`.
   * Creates/updates a Draft GitHub Release for the tag and attaches `unsigned-bundle.zip` and `ephemeral.pub`.
2. **Pause Gate:**
   * Workflow pauses and notifies maintainers.
3. **Maintainer Local Execution (`release-broker sign --run <id> --target mavencentral`):**
   * Authenticates via `go-gh` (`gh` CLI session).
   * Downloads `unsigned-bundle.zip` and `ephemeral.pub` from the Draft Release.
   * Lists the archive contents and SHA-256 checksums for maintainer confirmation.
   * Decrypts `.github/release/signing-key.age` in memory using `SSH_AUTH_SOCK` (or `~/.ssh/id_ed25519`).
   * Generates detached `.asc` signatures for all `.jar`, `.pom`, `.module` files and packs them into `signatures.zip`.
   * Prompts maintainer for temporary Maven Central Portal `username:password`, encrypts it with `ephemeral.pub` -> `secret.age`.
   * Uploads `signatures.zip` and `secret.age` to the Draft Release and approves the workflow.
4. **Publish Phase (CI Resumes):**
   * Downloads `signatures.zip` and `secret.age` from the Draft Release.
   * Merges `.asc` files into `build/staging-deploy` and zips into `final-bundle.zip`.
   * Decrypts `secret.age` in RAM using `/dev/shm/ephemeral.key` and uploads `final-bundle.zip` to Sonatype Central Portal (`https://central.sonatype.com/api/v1/publisher/upload`).
   * Publishes the GitHub Release and deletes temporary staging assets (`unsigned-bundle.zip`, `ephemeral.pub`, `secret.age`).

---

## 4. Iteration 1 Scope & Implementation Plan

1. **Step 1 — Go Module & Dependencies:**
   * Initialize Go module with `github.com/cli/go-gh/v2`, `filippo.io/age` (`agessh`), `github.com/ProtonMail/gopenpgp/v3`, and `github.com/spf13/cobra` (or stdlib `flag`).
2. **Step 2 — Implement `internal/core/vault.go` & `signer.go`:**
   * `EncryptForMaintainers(pgpPrivateKey []byte, githubUsers []string) ([]byte, error)`: Fetch `https://github.com/<user>.keys`, parse `ssh-ed25519` / `ssh-rsa` keys via `agessh.ParseRecipient`, encrypt into `.age` format.
   * `DecryptWithLocalSSH(ageData []byte) ([]byte, error)`: Try `agessh.NewSSHAgentIdentity` via `SSH_AUTH_SOCK` first, then fallback to `~/.ssh/id_ed25519` and `~/.ssh/id_rsa`.
   * `SignBytes(pgpPrivateKey []byte, data []byte) ([]byte, error)`: Generate ASCII-armored detached PGP signature using `gopenpgp`.
3. **Step 3 — Implement CLI Commands (`init`, `sync-team`, `sign`):**
   * `init`: Generates a new project PGP keypair (or imports an existing armored key), outputs the public key (for uploading to `keys.openpgp.org`), and writes `.github/release/signing-key.age`.
   * `sync-team`: Queries `GET /repos/{owner}/{repo}/collaborators` (filtering `maintain`/`admin` permissions or optional `--team` slug) and re-encrypts `.github/release/signing-key.age`.
   * `sign`: Executes the download -> verify -> in-memory sign -> encrypt ephemeral token -> upload -> approve flow.
4. **Step 4 — Reference GitHub Actions Workflow & Gradle Snippet:**
   * Create `workflows/reusable-release.yml` and a minimal `build.gradle.kts` `maven-publish` local staging configuration to test end-to-end against a test repository.

---

## 5. Known Edge Cases & Design Guardrails
* **GitHub SSH Key Types:** `https://github.com/<user>.keys` may contain `ecdsa-sha2-*` or `sk-ssh-*` keys that `agessh` does not support; filter and parse only supported `ssh-ed25519` and `ssh-rsa` lines, warning if a maintainer lacks a compatible key.
* **Ephemeral Runner Memory Across Jobs:** Separate GitHub Actions jobs run on separate VMs, so `/dev/shm` does not persist across jobs. Either:
  1. Keep Prepare and Publish in a **single job** using a pause action (e.g., `trstringer/manual-approval` or polling for `signatures.zip` on the Draft Release) so `/dev/shm/ephemeral.key` stays in RAM on the exact same VM, **OR**
  2. Have the maintainer run the final `curl` upload directly from the Go CLI on their laptop (eliminating `ephemeral.key` and `secret.age` completely while still requiring GitHub Environment approval to finalize the GitHub Release).
