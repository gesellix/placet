# When to use placet

Placet brings release secrets from the people who hold them into one approved
GitHub Actions job. It does not sign or publish anything itself, and it
does not need a server. This page helps you decide whether that is what you
need, and shows how placet fits with tools you may already use. To set it
up, continue with the [guide](guide.md), or look at complete setups for
[Maven Central](maven-central.md) and for [app stores](app-stores.md).

## Who it is for

Maintainers and teams that

- release from GitHub Actions on github.com,
- need signing keys or store credentials for that (PGP keys, Android
  keystores, Apple certificates, registry tokens),
- do not want to store them in GitHub,
- and do not run, or do not want to run, a secret manager.

It works for a single maintainer, and for a group that rarely or never meets
and still has to agree on who may release.

## When something else fits better

- **The registry accepts GitHub's OIDC token directly** ("trusted
  publishing", for example PyPI, npm and NuGet). Use that: a secret that does
  not exist cannot leak. You may still want placet for signing keys.
- **Releases must run unattended**, for example nightly builds. Placet waits
  for a person, on purpose.
- **You already run a secret manager that your jobs can reach**, and its
  rules for releasing secrets are enough for you.
- **You use GitHub Enterprise Server** or another CI system. Placet supports
  github.com only.

## How it fits with other tools

| Tool | Together with placet |
|---|---|
| GitHub Actions secrets | Placet replaces them for release secrets. Others, such as a token for a test service, can stay where they are. |
| GitHub Environments, rulesets, CODEOWNERS | Placet builds on them: the Environment gates the job, rulesets protect the release refs, CODEOWNERS protects `.placet/` (see the [guide](guide.md#8-repository-settings)). |
| Trusted publishing | Use it wherever a registry offers it, and placet for what remains. As of December 2026, we found no documented way for Maven Central, the Apple stores and the Microsoft Store. Google Play can be reached without a stored key through workload identity federation, if you set up a Google Cloud project for it; the upload keystore remains a secret. |
| Build services that accept GitHub's OIDC token (for example Develocity, through `gradle/actions/setup-gradle` from v6.5.0 on) | Use it, and keep no access key for the service, neither in GitHub nor in placet. Prefer a job other than the one that receives secrets (see the [security model](security.md#known-limitations)). |
| Sigstore (cosign), GitHub artifact attestations | They complement placet. They show users which workflow built an artifact, without a long-lived key. They do not produce the PGP, APK or Apple signatures that registries and stores require; the keys for those can come from placet. One release job can do both. |
| Password managers | A maintainer can keep secrets there. `placet deliver` reads them at delivery time with any command that prints the value (see [local vaults](guide.md#local-vaults-secrets-from-a-command)). |
| Password manager access tokens in CI (for example Proton Pass) | An alternative for jobs that must run unattended. The job logs in with an access token that can be limited to one vault or item, read-only, and expires (as of December 2026, Proton Pass offers 1 hour to 1 year); the token itself is stored as a CI secret, and its documentation describes no approval step. With placet, CI stores no token, and a person confirms each delivery. |
| Secret managers (HashiCorp Vault, 1Password, Infisical and others), cloud KMS | Alternatives with a different trade-off: they can serve jobs automatically, based on rules, but you run or pay for a service. With placet, a person confirms each delivery, and there is no service. |
| SOPS, git-crypt, fastlane match | They also keep encrypted secrets in git, but CI needs a long-lived key to decrypt them. With placet, the job has only a key of its own, created for that run. |

The research behind this table is in the
[specification](spec/spec-v1.md#4-prior-art).

## Trust in a distributed team

A team without shared infrastructure often ends up with a shared password, or
with one person who holds all the keys. Placet avoids both:

- **Everyone has their own identity.** Each maintainer creates a key pair on
  their own machine. No private key or passphrase is shared.
- **The list of maintainers is in the repository.** `.placet/maintainers`
  holds logins and public keys. Adding or removing someone is a change that
  others can review in a pull request.
- **Any maintainer can deliver** the secrets in the repository vault, so a
  release does not depend on one person or one time zone.
- **Actions have a name.** Vault entries and deliveries are signed by the
  maintainer who made them, and the job's log names who delivered.
- **The job is checked, not only the people.** `deliver` verifies which
  repository, workflow, job and ref asks for the secrets before it offers to
  send them.

Some of this still rests on the team:

- The maintainer list is not signed yet. Protect `.placet/` with CODEOWNERS
  and required reviews, and compare a new maintainer's keys over a second
  channel, such as a video call.
- Every maintainer can decrypt the whole repository vault. Someone who leaves
  keeps what they could decrypt, so rotate those secrets.
- One maintainer is enough to confirm a delivery. If you want a second
  person involved, set up required reviewers for the Environment and prevent
  self-review there: then whoever started the run cannot approve it.

## Repository vault or local vault

| | Repository vault | Local vault |
|---|---|---|
| Where the secrets are | Encrypted in the repository | Wherever your command reads them, such as a password manager |
| Who can deliver them | Every maintainer | Whoever has configured them on their machine |
| Protected by | Encryption to the maintainers' keys, and signatures | The tool behind the command, and your machine |
| Suits | Teams | A single releasing maintainer, or credentials that should not be in the repository, not even encrypted |

You can use both in one project, as long as each secret's name is in only one
of them.

## What to expect

- **A maintainer must be online while the job waits.** Without a delivery,
  the job times out without secrets.
- **Every step of the receiving job can read the secrets**, as with GitHub
  secrets. The difference is that no other job can, and that they are gone
  afterwards. Keep that job small.
- **Placet is at an early stage (0.x).** Details may still change; file
  formats are versioned, and newer versions read older ones.

The [security model](security.md) has the details and the known limitations.

Product and project names are trademarks or names of their owners, mentioned
only to identify and compare approaches; placet is not affiliated with or
endorsed by any of them.
