# Release to Maven Central

This recipe publishes a Java library to Maven Central from GitHub Actions,
without storing the PGP key or the Maven Central token in GitHub. It assumes
that you know the [guide](guide.md), which explains each part in detail. The
Gradle variant is the setup of a library that is released this way.

Maven Central accepts no OIDC token from GitHub (as of December 2026), so a
release needs two credentials, stored as four secrets:

| Secret | Value |
|---|---|
| `gpg-signing-key` | The private PGP key, ASCII-armored, protected by a passphrase. |
| `gpg-signing-password` | Its passphrase. |
| `sonatype-username`, `sonatype-password` | A [user token](https://central.sonatype.com/usertoken) of the Central Portal, not your login. Choose an expiry date when you create it. |

## 1. Store the secrets

Choose one of the two [kinds of vault](when-to-use.md#repository-vault-or-local-vault).
The names of the secrets are the same in both, so the rest of this recipe does not
change.

### In the repository vault

Suits several maintainers who release. The values are committed, encrypted to
each of them:

```sh
gpg --armor --export-secret-keys <fingerprint> | placet vault add gpg-signing-key
placet vault add gpg-signing-password    # asks for the value without echo
placet vault add sonatype-username
placet vault add sonatype-password
```

### In a local vault

Suits a single releasing maintainer, or credentials that should not be in the
repository, not even encrypted. The values stay in your password manager, and
placet runs a command to read each one when you deliver. This example uses a
KeePass database, `release.kdbx`, and the PwdMgr CLI. The database has two entries:

- "Maven signing key", with the passphrase as its password and the armored
  private key as the attachment `signing-key.asc`,
- "Maven Central token", with the token's username and password.

Declare them in a checkout of the repository:

```sh
placet vault add gpg-signing-key --to release-kdbx --create \
  --passphrase-prompt "Master password of release.kdbx" \
  -- pwdmgr get --database ~/Secrets/release.kdbx --entry "Maven signing key" --attachment signing-key.asc
placet vault add gpg-signing-password --to release-kdbx \
  -- pwdmgr get --database ~/Secrets/release.kdbx --entry "Maven signing key" --field password
placet vault add sonatype-username --to release-kdbx \
  -- pwdmgr get --database ~/Secrets/release.kdbx --entry "Maven Central token" --field username
placet vault add sonatype-password --to release-kdbx \
  -- pwdmgr get --database ~/Secrets/release.kdbx --entry "Maven Central token" --field password
```

Each command runs once as a check. The result is a file in your configuration
directory, outside the repository (`~/.config/placet/repos/<owner>/<repo>/vaults`
on Linux, [other systems](guide.md#local-vaults-secrets-from-a-command)). You can
also write it yourself:

```
format: 1

[vault release-kdbx]
type:       command
passphrase: Master password of release.kdbx
secret gpg-signing-key:      pwdmgr get --database ~/Secrets/release.kdbx --entry "Maven signing key" --attachment signing-key.asc
secret gpg-signing-password: pwdmgr get --database ~/Secrets/release.kdbx --entry "Maven signing key" --field password
secret sonatype-username:    pwdmgr get --database ~/Secrets/release.kdbx --entry "Maven Central token" --field username
secret sonatype-password:    pwdmgr get --database ~/Secrets/release.kdbx --entry "Maven Central token" --field password
```

It holds commands, no secrets. For another library with the same key and token,
copy the file to the directory of that repository.

### Check them

`placet vault list` shows where each secret comes from, and `placet vault verify`
checks that all four can be read; it prints sizes, never values. A name may be in
only one of the vaults. The public key must be on a
[key server that Maven Central supports](https://central.sonatype.org/publish/requirements/gpg/).

## 2. Allow the release job to receive them

`.placet/delivery`:

```
format: 1

[release]
workflow:    .github/workflows/release.yml
job:         release
environment: release
ref:         refs/tags/v*
secrets:     gpg-signing-key gpg-signing-password sonatype-username sonatype-password
```

Commit it, then create the Environment and the tag rulesets:

```sh
placet settings plan     # shows what is missing
placet settings apply    # asks, then makes the changes
```

## 3. The workflow

```yaml
name: Release
on:
  release:
    types: [released]

permissions: {}

jobs:
  release:                    # the name in .placet/delivery
    runs-on: ubuntu-latest
    environment: release
    timeout-minutes: 40       # with up to 15 minutes of waiting for you
    permissions:
      contents: read
      id-token: write         # binds the delivery to this job
    steps:
      - uses: actions/checkout@<sha> # <version>
        with:
          persist-credentials: false
      - uses: actions/setup-java@<sha> # <version>
        with:
          distribution: temurin
          java-version: '21'
      - uses: gradle/actions/setup-gradle@<sha> # <version>
        with:
          cache-disabled: true
      - name: Set the version
        env:
          TAG_NAME: ${{ github.event.release.tag_name }}
        run: echo "RELEASE_VERSION=${TAG_NAME#v}" >> "$GITHUB_ENV"

      # Before the secrets arrive, so that a failing test does not ask for them.
      - name: Build and test
        run: ./gradlew clean build -Pversion="$RELEASE_VERSION"

      - id: secrets
        uses: gesellix/placet/receive@<sha> # <version>
        with:
          secrets: gpg-signing-key gpg-signing-password sonatype-username sonatype-password
          timeout: 15m

      - name: Publish
        env:
          SECRETS_DIR: ${{ steps.secrets.outputs.secrets-dir }}
        run: |
          ORG_GRADLE_PROJECT_signingKey="$(cat "$SECRETS_DIR/gpg-signing-key")"
          ORG_GRADLE_PROJECT_signingPassword="$(cat "$SECRETS_DIR/gpg-signing-password")"
          SONATYPE_USERNAME="$(cat "$SECRETS_DIR/sonatype-username")"
          SONATYPE_PASSWORD="$(cat "$SECRETS_DIR/sonatype-password")"
          export ORG_GRADLE_PROJECT_signingKey ORG_GRADLE_PROJECT_signingPassword SONATYPE_USERNAME SONATYPE_PASSWORD
          ./gradlew --no-daemon publish closeAndReleaseStagingRepositories -Pversion="$RELEASE_VERSION"

      - if: always()
        uses: gesellix/placet/cleanup@<sha> # <version>
        with:
          dir: ${{ steps.secrets.outputs.dir }}
```

- **The secrets are set in one step only**, not for the job, so the build and
  test step before it cannot see them.
- **`cache-disabled`**: a manipulated cache entry must not end up in a
  published artifact.
- **`--no-daemon`**: no Gradle process that knows the secrets stays behind.
- The profile needs the job's name. A matrix changes it, for example to
  `release (21)`.

## 4. The build

### Gradle

Gradle signs with the key from memory, so the runner needs no `gpg` and no
keyring. There is no official Gradle plugin for the Central Portal; this uses
the [Gradle Nexus Publish Plugin](https://github.com/gradle-nexus/publish-plugin)
with Sonatype's
[staging API](https://central.sonatype.org/publish/publish-portal-ossrh-staging-api/):

```kotlin
plugins {
  `java-library`
  `maven-publish`
  signing
  id("io.github.gradle-nexus.publish-plugin") version "2.0.0"
}

// The publication "library", with the POM and the sources and javadoc jars
// that Maven Central requires, is left out here.

signing {
  // a release fails without the key, other builds do not need it
  isRequired = version != "unspecified"
  val signingKey: String? by project
  val signingPassword: String? by project
  useInMemoryPgpKeys(signingKey, signingPassword)
  sign(publishing.publications["library"])
}

nexusPublishing {
  repositories {
    sonatype {
      nexusUrl.set(uri("https://ossrh-staging-api.central.sonatype.com/service/local/"))
      snapshotRepositoryUrl.set(uri("https://central.sonatype.com/repository/maven-snapshots/"))
      username.set(System.getenv("SONATYPE_USERNAME"))
      password.set(System.getenv("SONATYPE_PASSWORD"))
    }
  }
}
```

### Maven

This variant was tested up to the finished, signed bundle, not with a real
release. The [GPG plugin](https://maven.apache.org/plugins/maven-gpg-plugin/sign-mojo.html)
can sign without `gpg` as well (`bc`, from version 3.2.0 on), and Sonatype's
[own plugin](https://central.sonatype.org/publish/publish-portal-maven/) uploads.
In a profile, so that other builds need no key:

```xml
<profile>
  <id>release</id>
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-gpg-plugin</artifactId>
        <version>3.2.8</version>
        <executions>
          <execution>
            <goals><goal>sign</goal></goals>
          </execution>
        </executions>
        <configuration>
          <signer>bc</signer>
        </configuration>
      </plugin>
      <plugin>
        <groupId>org.sonatype.central</groupId>
        <artifactId>central-publishing-maven-plugin</artifactId>
        <version>0.12.0</version>
        <extensions>true</extensions>
        <configuration>
          <autoPublish>true</autoPublish>
          <waitUntil>published</waitUntil>
        </configuration>
      </plugin>
    </plugins>
  </build>
</profile>
```

A settings file in the repository, such as `.github/maven-settings.xml`, names the
variables, not the values:

```xml
<settings>
  <servers>
    <server>
      <id>central</id>
      <username>${env.SONATYPE_USERNAME}</username>
      <password>${env.SONATYPE_PASSWORD}</password>
    </server>
  </servers>
</settings>
```

In the workflow, leave out `setup-gradle`, and replace the two Gradle steps:

```yaml
      - name: Build and test
        run: |
          mvn -B versions:set -DnewVersion="$RELEASE_VERSION" -DgenerateBackupPoms=false
          mvn -B verify

      # ... receive ...

      - name: Publish
        env:
          SECRETS_DIR: ${{ steps.secrets.outputs.secrets-dir }}
        run: |
          MAVEN_GPG_KEY="$(cat "$SECRETS_DIR/gpg-signing-key")"
          MAVEN_GPG_PASSPHRASE="$(cat "$SECRETS_DIR/gpg-signing-password")"
          SONATYPE_USERNAME="$(cat "$SECRETS_DIR/sonatype-username")"
          SONATYPE_PASSWORD="$(cat "$SECRETS_DIR/sonatype-password")"
          export MAVEN_GPG_KEY MAVEN_GPG_PASSPHRASE SONATYPE_USERNAME SONATYPE_PASSWORD
          mvn -B -s .github/maven-settings.xml -Prelease -DskipTests deploy
```

To try it without publishing, add `-DskipUpload=true`: the bundle is then in
`target/central-publishing/`.

## 5. Release

```sh
gh release create v1.2.0 --generate-notes
placet deliver --tag v1.2.0
```

Check the summary and confirm. The job builds and tests, asks for the secrets,
and publishes. The new version can be downloaded from Maven Central some
minutes after the job has ended.

- **The job failed before "Publish"**, or nobody delivered in time: nothing was
  published. Re-run the failed job and deliver again.
- **The job failed in "Publish"**: look at the
  [deployments](https://central.sonatype.com/publishing/deployments) before you
  re-run it. A version on Maven Central can never be changed or removed.
- **Limits:** Maven Central limits how much an organization may publish per
  calendar month. The [Usage Center](https://central.sonatype.com/publishing/usage)
  shows yours; look there before you release many libraries at once.

## Moving an existing project

1. Store the original key and passphrase as in step 1: GitHub does not show the
   values of its secrets. Create a new token for placet.
2. Switch the workflow and make a release.
3. When it is on Maven Central, delete the secrets in GitHub, also those of the
   organization once no other repository uses them.
4. Revoke the old token.

The PGP key can stay the same. If you think that it was exposed, make a new one
and publish it before the next release.

## When the key or the token expires

- **The PGP key:** extend it with `gpg --quick-set-expire <fingerprint> 2y`, upload
  the public key to the key servers again, and replace the stored private key:
  with `placet vault add gpg-signing-key --replace` in the repository vault, or in
  your password manager for a local vault, whose commands stay the same. The
  fingerprint does not change.
- **The token:** create a new one and replace both values in the same way. placet
  does not warn before it expires.

Product and project names are trademarks or names of their owners, mentioned
only to identify them; placet is not affiliated with or endorsed by any of
them.
