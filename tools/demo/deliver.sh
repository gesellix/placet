#!/usr/bin/env bash
# Record a real delivery into delivery-test.yml: docs/images/deliver.gif and
# .mp4. Run from the repository root through "make recording-deliver", after
# "make demo-image". Takes an optional run ID of a run that waits already;
# without it, it starts delivery-test.yml and waits until the job runs.
#
# It asks for the passphrase of your placet identity: you must be a
# maintainer in .placet/maintainers. The passphrase goes only into a
# temporary tape (tools/demo/.deliver.secret.tape, git-ignored), which is
# deleted at the end, also when the recording fails.
set -euo pipefail

repo=${PLACET_DEMO_REPO:-gesellix/placet}
image=${PLACET_DEMO_IMAGE:-placet-demo}
secrets="test-text test-binary test-local-text test-local-binary"

# The identity, where placet looks for it.
identity=${PLACET_IDENTITY:-}
if [ -z "$identity" ]; then
  case "$(uname -s)" in
    Darwin) identity="$HOME/Library/Application Support/placet/identity.age" ;;
    *) identity="${XDG_CONFIG_HOME:-$HOME/.config}/placet/identity.age" ;;
  esac
fi
pub="${identity%.age}.pub"
[ -r "$identity" ] && [ -r "$pub" ] || { echo "No placet identity at $identity (set PLACET_IDENTITY)." >&2; exit 1; }

tape=tools/demo/.deliver.secret.tape
read -rsp "Passphrase of your placet identity: " pass; echo
case "$pass" in *'"'*|*@@*) echo "The passphrase cannot go into a tape (it contains \" or @@)." >&2; exit 1 ;; esac
trap 'rm -f "$tape"' EXIT
(umask 077; PASS="$pass" perl -pe 's/\@\@PASSPHRASE\@\@/$ENV{PASS}/g' tools/demo/deliver.tape.in > "$tape")
unset pass

run=${1:-}
if [ -z "$run" ]; then
  echo "Starting delivery-test.yml ..."
  gh workflow run delivery-test.yml -R "$repo" -f version=release -f secrets="$secrets"
  sleep 5
  run=$(gh run list -R "$repo" -w delivery-test.yml -L 1 --json databaseId --jq '.[0].databaseId')
  echo "Run $run: https://github.com/$repo/actions/runs/$run"
  until [ "$(gh run view "$run" -R "$repo" --json status --jq .status)" = in_progress ]; do sleep 5; done
  echo "The job runs; giving it 20 s to publish its request ..."
  sleep 20
fi

GITHUB_TOKEN=$(gh auth token) docker run --rm \
  -e GITHUB_TOKEN \
  -v "$PWD":/repo -w /repo \
  -v "$identity":/home/maintainer/.config/placet/identity.age:ro \
  -v "$pub":/home/maintainer/.config/placet/identity.pub:ro \
  "$image" "$tape"

gh run watch "$run" -R "$repo" --exit-status >/dev/null && echo "Run $run passed."
