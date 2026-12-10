#!/usr/bin/env bash
# Signs an appliance update tree built by build-appliance-update.sh (#673)
# with the OpenVIBES package key, checks the signature against PUBKEY alone
# (as the appliance does: gpgv with a keyring of its installed keys) and
# every file against SHA256SUMS, then packs OUT_DIR/openvibes-appliance-
# update-<VERSION>.tar. Exits non-zero unless all pass.
# Usage: sign-appliance-update.sh OUT_DIR PUBKEY
# Env: RPM_SIGNING_KEY (armoured secret key), RPM_SIGNING_PASSPHRASE. The
# keyring and passphrase file live in a temp directory removed on exit.
set -euo pipefail
[[ $# == 2 ]] || { echo "usage: $0 OUT_DIR PUBKEY" >&2; exit 2; }
out=$1 pubkey=$2
tree=$out/openvibes-appliance-update
[[ -s $tree/SHA256SUMS ]] || { echo "$tree/SHA256SUMS is missing: build the tree first" >&2; exit 1; }
T=$(mktemp -d)
export GNUPGHOME=$T/gnupg
trap 'gpgconf --kill all 2>/dev/null || true; rm -rf "$T"' EXIT
mkdir -m 0700 "$GNUPGHOME"
printf '%s' "$RPM_SIGNING_KEY" | gpg --batch --quiet --import
(umask 077 && printf '%s' "$RPM_SIGNING_PASSPHRASE" > "$T/pass")
rm -f "$tree/SHA256SUMS.asc"
gpg --batch --pinentry-mode loopback --passphrase-file "$T/pass" \
    --detach-sign --armor -o "$tree/SHA256SUMS.asc" "$tree/SHA256SUMS"
gpg --batch --dearmor < "$pubkey" > "$T/trusted.gpg"
gpgv --keyring "$T/trusted.gpg" "$tree/SHA256SUMS.asc" "$tree/SHA256SUMS" 2>/dev/null \
    || { echo "SHA256SUMS.asc does not verify against $pubkey: wrong signing key?" >&2; exit 1; }
(cd "$tree" && sha256sum --check --quiet --strict SHA256SUMS)
file=$(bash "$(dirname "$0")/build-appliance-update.sh" --pack "$out")
ls -l "$file"
