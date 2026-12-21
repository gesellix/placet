#!/bin/sh
# Create the demo KeePass database for the local vault in deliver.tape, in
# the recording container: master password "demo-master", entry
# "Placet test" with the password "not-a-real-value" and an attachment
# test.bin (3000 random bytes). Dummy values only.
set -eu
db=$1
mkdir -p "$(dirname "$db")"
pw=$(mktemp)
trap 'rm -f "$pw"' EXIT
printf 'demo-master\n' > "$pw"
pwdmgr create-db -d "$db" --password-file "$pw" >/dev/null
# create asks: title, username, generate a password (n), password, then
# optional fields.
printf 'Placet test\ntest-user\nn\nnot-a-real-value\n\n\n\n\n\n' |
  pwdmgr create -d "$db" --password-file "$pw" >/dev/null
bin=$(mktemp -d)/test.bin
head -c 3000 /dev/urandom > "$bin"
pwdmgr attachment add "$bin" -d "$db" --entry "Placet test" --password-file "$pw" >/dev/null
