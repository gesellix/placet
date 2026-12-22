# Terminal recordings

The recordings in [docs/images](../../docs/images) are made with
[VHS](https://github.com/charmbracelet/vhs): a tape file types commands into
a terminal in a container and renders a GIF and an MP4. The guide shows the
GIFs; the website plays the MP4s (`site/layouts/_markup/render-image.html`).

```sh
make recordings                  # setup.gif/.mp4: keygen, init, vault add, vault verify
make recording-deliver           # deliver.gif/.mp4: a real delivery (asks for your passphrase)
make recording-deliver RUN=<id>  # the same, for a run of delivery-test.yml that waits already
```

Both build the image `placet-demo` first (`make demo-image`), with placet
built from this checkout, so a recording shows the code it documents.
`deliver` prints its version, taken from `git describe`; for a recording that
goes into a release, pass it: `make recording-deliver DEMO_VERSION=v0.7.0`.
Re-record when the output in a recording changes; every new version adds
to the repository's history.

## What is in the image

- **VHS**, and **CA certificates**: the VHS image has none, and `placet
  deliver` talks to api.github.com.
- **A system bus with a stand-in logind** (`fakelogind/`,
  `dbus-system.conf`, `entrypoint.sh`). `placet deliver` asks logind to
  keep the computer awake; without it, every recording would start with a
  warning. The stand-in answers that one call and inhibits nothing, and the
  bus policy allows everything: both exist for this container only.
- **placet**, built from this checkout.
- **The PwdMgr CLI**, from its public `pwdmgr-peer` image, for the local
  vault in the delivery recording.

The images are pinned in `.github/tools/Dockerfile`, like the other tools.

## The delivery recording

`deliver.sh` (through `make recording-deliver`) starts `delivery-test.yml`
with four test secrets, waits until the job asks, and records `placet
deliver` against it with your identity, mounted read-only. Two secrets come
from the repository vault, two from a local vault (`vaults`): a KeePass
database with dummy values that `make-kdbx.sh` creates in the container.

You must be a maintainer in `.placet/maintainers`, with a `gh` login. The
script asks for your passphrase and puts it into a temporary copy of
`deliver.tape.in` (`.deliver.secret.tape`, git-ignored), which it deletes at
the end. The other values in the tapes are dummies.
