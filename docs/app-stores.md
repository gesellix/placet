# Release apps to several stores

This recipe is for an app that is released to more than one place from one
tag: Google Play, the App Store, the Microsoft Store, and signed downloads for
Android and macOS. It assumes that you know the [guide](guide.md). It follows
the setup of PwdMgr, a password manager app, whose release serves eight jobs
with one approval.

placet brings the credentials to the jobs. Building, signing and uploading
stays with your tools; the commands here are examples.

## Which secrets

| Target | Secrets | Expires |
|---|---|---|
| Android APK | `android-keystore`, `android-keystore-password` | Keystore: when its certificate does. Keep the key as long as the app exists. |
| Google Play, signing the bundle | `android-upload-keystore`, `android-upload-keystore-password` | As above. Google can reset an upload key. |
| Google Play, upload | `play-service-account`: the JSON key of a Google Cloud service account | No, unless your organization limits it. |
| App Store, TestFlight | `ios-codesign-p12`, `ios-codesign-password`, `ios-provisioning-profile`, `apple-api-key` | Certificate and profile: after a year. |
| macOS, outside the App Store | `macos-codesign-p12`, `macos-codesign-password`, `apple-api-key` (notarization) | Certificate: see its date. |
| Microsoft Store | `msstore-client-secret`: of a Microsoft Entra application | After 24 months at most. |

- **Store files as they are.** Base64, as GitHub secrets need it for binary
  files, is not necessary.
- **IDs are not secrets.** Tenant ID, client ID, or the names of tracks can be
  GitHub variables.
- **Give each credential few rights.** The service account for Google Play, for
  example, needs the permission to release to testing tracks of this one app,
  and none for production if you do that step by hand.

For Google Play, workload identity federation is a way without a stored key, see
[When to use placet](when-to-use.md#how-it-fits-with-other-tools).

## Store them

Both [kinds of vault](when-to-use.md#repository-vault-or-local-vault) work, also
side by side, as long as each name is in only one of them. Profiles and workflows
are the same either way.

**Repository vault:** the values are committed, encrypted to every maintainer.

```sh
placet vault add ios-codesign-p12 --file dist.p12
placet vault add ios-codesign-password    # asks for the value without echo
```

**Local vault:** the values stay in your password manager, and placet runs a
command to read each one when you deliver. PwdMgr is released this way, with its
own command line and a KeePass database. Keep one entry per credential there, with
the file as an attachment and its password as the entry's password, and declare
them in a checkout of the repository:

```sh
placet vault add ios-codesign-p12 --to release-kdbx --create \
  --passphrase-prompt "Master password of release.kdbx" \
  -- pwdmgr get --database ~/Secrets/release.kdbx --entry "Apple Distribution" --attachment dist.p12
placet vault add ios-codesign-password --to release-kdbx \
  -- pwdmgr get --database ~/Secrets/release.kdbx --entry "Apple Distribution" --field password
```

This writes the local vaults file, in your configuration directory and outside
the repository ([where it is](guide.md#local-vaults-secrets-from-a-command)). For
many secrets, it is easier to write it yourself. For all targets of the table:

```
format: 1

[vault release-kdbx]
type:       command
passphrase: Master password of release.kdbx

secret android-keystore:                 pwdmgr get --database ~/Secrets/release.kdbx --entry "Android release key" --attachment release.jks
secret android-keystore-password:        pwdmgr get --database ~/Secrets/release.kdbx --entry "Android release key" --field password
secret android-upload-keystore:          pwdmgr get --database ~/Secrets/release.kdbx --entry "Android upload key" --attachment upload.jks
secret android-upload-keystore-password: pwdmgr get --database ~/Secrets/release.kdbx --entry "Android upload key" --field password
secret play-service-account:             pwdmgr get --database ~/Secrets/release.kdbx --entry "Google Play" --attachment service-account.json

secret ios-codesign-p12:         pwdmgr get --database ~/Secrets/release.kdbx --entry "Apple Distribution" --attachment dist.p12
secret ios-codesign-password:    pwdmgr get --database ~/Secrets/release.kdbx --entry "Apple Distribution" --field password
secret ios-provisioning-profile: pwdmgr get --database ~/Secrets/release.kdbx --entry "Apple Distribution" --attachment app.mobileprovision
secret macos-codesign-p12:       pwdmgr get --database ~/Secrets/release.kdbx --entry "Apple Developer ID" --attachment developer-id.p12
secret macos-codesign-password:  pwdmgr get --database ~/Secrets/release.kdbx --entry "Apple Developer ID" --field password
secret apple-api-key:            pwdmgr get --database ~/Secrets/release.kdbx --entry "App Store Connect API" --attachment key.json

secret msstore-client-secret: pwdmgr get --database ~/Secrets/release.kdbx --entry "Microsoft Store" --field "Client secret"
```

- Any command that prints the value on standard output works in place of `pwdmgr`.
- One database means one question for its master password, also with `--tag`. Use
  one for the release secrets only, because deliver keeps the password in memory
  while it follows a release.
- The file holds commands, no secrets, and only you have it. Another maintainer who
  delivers needs a file and a database of their own.

Check the result with `placet vault list` (where each secret comes from) and
`placet vault verify` (runs every command, prints sizes, never values).

## One profile per job

Each job gets only what it needs, so the job that uploads to one store never
sees the keys of another:

```
format: 1

[android]
workflow:    .github/workflows/release.yml
job:         android / build
environment: release
ref:         refs/tags/v*
secrets:     android-keystore android-keystore-password android-upload-keystore android-upload-keystore-password

[ios]
workflow:    .github/workflows/release.yml
job:         ios / build
environment: release
ref:         refs/tags/v*
secrets:     ios-codesign-p12 ios-codesign-password ios-provisioning-profile apple-api-key

[macos]
workflow:    .github/workflows/release.yml
job:         macos / build
environment: release
ref:         refs/tags/v*
secrets:     macos-codesign-p12 macos-codesign-password apple-api-key

[play]
workflow:    .github/workflows/release.yml
job:         play / upload
environment: play
ref:         refs/tags/v*
secrets:     play-service-account

[msstore]
workflow:    .github/workflows/release.yml
job:         msstore / submit
environment: msstore
ref:         refs/tags/v*
secrets:     msstore-client-secret
```

The names with a slash belong to jobs in workflows that `release.yml` calls, one
file per target:

```yaml
name: Release
on:
  push:
    tags: ['v*']

permissions: {}

jobs:
  android:
    permissions:
      contents: write   # uploads the APK to the GitHub release
      id-token: write   # the called job needs it for receive
    uses: ./.github/workflows/android.yml

  play:
    needs: android      # takes the bundle that this job built
    permissions:
      contents: read
      actions: read
      id-token: write
    uses: ./.github/workflows/play.yml
    with:
      tag: ${{ github.ref_name }}

  # ios, macos, windows and msstore in the same way
```

- `permissions` of the call is the most that the called job can get, so
  `id-token: write` is needed in both places.
- To start a called workflow by hand as well (`workflow_dispatch`), give it a
  second profile: then `workflow` is that file and `job` the name without the
  caller, such as `upload`.
- `placet profiles check` finds names that do not fit, `placet settings plan`
  the missing Environments and rulesets.

## Build and upload in separate jobs

A build runs a lot of code: your dependencies, plugins, the build tools. An
upload needs one program. So let one job build and sign, and keep the result as
a workflow artifact, and let another job upload it with the store's credential:

```yaml
jobs:
  upload:
    runs-on: ubuntu-latest
    environment: play
    timeout-minutes: 45
    permissions:
      contents: read
      actions: read     # the bundle is an artifact of this run
      id-token: write
    steps:
      - uses: actions/checkout@<sha> # <version>
        with:
          persist-credentials: false

      # Everything that can fail without the secret comes first: release notes,
      # the version, the download, building or installing the upload tool.
      - name: Download the bundle
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh run download "$GITHUB_RUN_ID" --name app-bundle --dir bundle

      - id: secrets
        uses: gesellix/placet/receive@<sha> # <version>
        with:
          secrets: play-service-account
          timeout: 15m

      - name: Upload
        env:
          SECRETS_DIR: ${{ steps.secrets.outputs.secrets-dir }}
        run: ./upload-tool --key-file "$SECRETS_DIR/play-service-account" --bundle bundle/app.aab

      - if: always()
        uses: gesellix/placet/cleanup@<sha> # <version>
        with:
          dir: ${{ steps.secrets.outputs.dir }}
```

`./upload-tool` stands for the tool you use. The job for the Microsoft Store looks
the same, with its package and `msstore-client-secret`.

If your tool has a mode that only checks, make it available by hand
(`workflow_dispatch`), and use it for the first delivery to each store: it shows
whether the credential works, and changes nothing.

## Signing

All of these run after `receive`, with `SECRETS_DIR` set as above.

### Android

```sh
KEYSTORE_PASSWORD="$(cat "$SECRETS_DIR/android-upload-keystore-password")" \
  ./gradlew bundleRelease -Pkeystore="$SECRETS_DIR/android-upload-keystore"
```

The names of the property and the variable are up to your `signingConfigs`. If you
build in a container, mount only the one key that this build signs with, read-only.
Check the certificate of the result before you upload it: a bundle signed with
another key is refused.

### iOS

`codesign` takes the certificate from a keychain. Create one for this job:

```sh
keychain="$RUNNER_TEMP/signing.keychain-db"
password="$(openssl rand -hex 24)"   # only for this keychain
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$SECRETS_DIR/ios-codesign-p12" -k "$keychain" -f pkcs12 \
  -P "$(cat "$SECRETS_DIR/ios-codesign-password")" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null
security list-keychains -d user -s "$keychain" login.keychain-db
security find-identity -v -p codesigning "$keychain"
```

If `codesign` then fails with `errSecInternalComponent`, Apple's intermediate
certificate is missing: import it from
[Apple's list](https://www.apple.com/certificateauthority/) into the same
keychain. Delete the keychain in a step with `if: always()`
(`security delete-keychain`): `cleanup` removes only what placet wrote.

The upload to TestFlight uses the App Store Connect API key. `xcrun altool` looks
for a file named `AuthKey_<key id>.p8` in `$API_PRIVATE_KEYS_DIR`, so copy the
secret there under this name, and delete it afterwards as well.

### macOS

With [rcodesign](https://github.com/indygreg/apple-platform-rs), signing and
notarization need no keychain, and also run on Linux:

```sh
rcodesign sign --p12-file "$SECRETS_DIR/macos-codesign-p12" \
  --p12-password-file "$SECRETS_DIR/macos-codesign-password" \
  --code-signature-flags runtime MyApp.app
rcodesign notary-submit --api-key-path "$SECRETS_DIR/apple-api-key" --staple MyApp.app
```

- rcodesign reads the API key as a JSON file of its own (`rcodesign
  encode-app-store-connect-api-key`), not as the `.p8`. If iOS and macOS share
  the secret, store one form and derive the other in the job.
- The `.p12` must hold the Developer ID certificate and its key, but not Apple's
  CA certificate: rcodesign may then sign with the wrong one, and the
  notarization fails. `openssl pkcs12 -in <file> -nokeys | grep -c 'BEGIN
  CERTIFICATE'` must print 1.

macOS runners have no memory-backed storage, so the secrets are on the disk of
the runner until `cleanup` removes them (see the
[security model](security.md#known-limitations)).

## Release

```sh
git tag v1.4.0 && git push origin v1.4.0
placet deliver --tag v1.4.0
```

deliver lists all profiles that allow the tag, asks once, and then serves each
job when it asks, also a store upload that starts long after the build. Secrets
that no vault has are listed at the start.

- **Set `--keep-unlocked` to the length of your release.** After that time (30
  minutes by default), a job that asks makes deliver ask for the passphrases again.
- **A re-run asks again**, job by job. Before you re-run a job that failed after
  its upload, look at the store: many refuse a second upload of the same version.
- **The approval covers the delivery, not the store's review.** Whether an update
  then goes live by itself is a setting of the store.

## Moving an existing project

Move one target at a time. A repository variable makes that a switch, and the
way back:

```yaml
      - id: secrets
        if: contains(vars.PLACET_JOBS, 'android')
        uses: gesellix/placet/receive@<sha> # <version>
        with:
          secrets: android-keystore android-keystore-password

      - name: Use the GitHub secrets
        if: ${{ !contains(vars.PLACET_JOBS, 'android') }}
        # ... the steps you have today
```

1. Put the original files and passwords into a vault: GitHub does not show the
   values of its secrets. `placet vault verify` checks that all can be read.
2. Add the target to the variable (`gh variable set PLACET_JOBS --body "android"`)
   and make a release, for example a release candidate.
3. When it worked, delete the target's secrets in GitHub. A secret that two
   targets share, such as the Apple API key, goes last.
4. When all have moved, remove the variable and the old steps.

A new project needs none of this: use `receive` from the start.

Product and project names are trademarks or names of their owners, mentioned
only to identify them; placet is not affiliated with or endorsed by any of
them.
