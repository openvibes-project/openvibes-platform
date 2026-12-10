#!/usr/bin/env bash
# Tests scripts/fetch-agent-packages.sh with a throwaway key and a made-up
# release: a good release is taken; a wrong pin, a changed file, a .sig by
# another key or a missing .sig is refused, and so (with rpmsign, as in CI)
# is an unsigned RPM.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export GNUPGHOME=$T/gnupg; mkdir -m 0700 "$GNUPGHOME"
key() { # NAME → its fingerprint; the public key in $T/NAME.pub
    gpg --batch --quiet --passphrase "" --quick-gen-key "$1 <$1@example.invalid>" rsa2048 sign 1d 2>/dev/null
    fpr=$(gpg --with-colons --list-secret-keys "$1@example.invalid" | awk -F: '$1=="fpr"{print $10; exit}')
    gpg --armor --export "$fpr" > "$T/$1.pub"
    echo "$fpr"
}
GOOD=$(key good); OTHER=$(key other)
release() { # DIR → a release in DIR signed by "good"; prints its pin file
    mkdir -p "$1"
    printf 'deb bytes' > "$1/openvibes-agent_9.9.9-1_amd64.deb"
    gpg --batch --quiet -u "$GOOD" --detach-sign -o "$1/openvibes-agent_9.9.9-1_amd64.deb.sig" "$1/openvibes-agent_9.9.9-1_amd64.deb"
    if command -v rpmsign >/dev/null; then
        mkdir -p "$T/build"
        printf 'Name: openvibes-agent\nVersion: 9.9.9\nRelease: 1\nSummary: t\nLicense: MIT\nBuildArch: noarch\n%%description\nt\n%%files\n' > "$T/build/a.spec"
        rpmbuild -bb --define "_topdir $T/build" "$T/build/a.spec" >/dev/null 2>&1
        cp "$T"/build/RPMS/noarch/*.rpm "$1/"
        [[ ${2:-signed} == unsigned ]] || rpmsign --addsign --define "_gpg_name $GOOD" "$1"/*.rpm >/dev/null
    fi
    (cd "$1" && sha256sum -- * > SHA256SUMS)
    printf 'version=9.9.9\nsha256sums=%s\n' "$(sha256sum "$1/SHA256SUMS" | cut -d' ' -f1)" > "$1.pin"
}
fetch() { # DIR → the fetch script's verdict on it
    OV_AGENT_PACKAGES_FROM=$1 OV_AGENT_RELEASE_PIN=$1.pin OV_PACKAGES_KEY=$T/good.pub \
        OV_AGENT_PACKAGES_OUT=$1.out bash "$ROOT/scripts/fetch-agent-packages.sh" >/dev/null 2>"$1.err"
}
refused() { # WHY DIR
    if fetch "$2"; then echo "FAIL: $1 was taken"; exit 1; fi
}
release "$T/good"
fetch "$T/good" || { echo "FAIL: a good release was refused:"; cat "$T/good.err"; exit 1; }
cmp -s "$T/good/SHA256SUMS" "$T/good.out/9.9.9/SHA256SUMS" || { echo "FAIL: not copied out"; exit 1; }

# Another pin: a digest no release has (changing one digit can leave it as it was).
release "$T/pin"; sed -i "s/^sha256sums=.*/sha256sums=$(printf '0%.0s' {1..64})/" "$T/pin.pin"
refused "a release whose SHA256SUMS is not the pinned one" "$T/pin"
release "$T/changed"; printf 'other bytes' > "$T/changed/openvibes-agent_9.9.9-1_amd64.deb"
refused "a changed file" "$T/changed"
release "$T/othersig"
gpg --batch --quiet --yes -u "$OTHER" --detach-sign -o "$T/othersig/openvibes-agent_9.9.9-1_amd64.deb.sig" "$T/othersig/openvibes-agent_9.9.9-1_amd64.deb"
(cd "$T/othersig" && sha256sum -- $(ls | grep -v SHA256SUMS) > SHA256SUMS)
printf 'version=9.9.9\nsha256sums=%s\n' "$(sha256sum "$T/othersig/SHA256SUMS" | cut -d' ' -f1)" > "$T/othersig.pin"
refused "a .sig by another key" "$T/othersig"
release "$T/nosig"; rm "$T/nosig/openvibes-agent_9.9.9-1_amd64.deb.sig"
(cd "$T/nosig" && sha256sum -- $(ls | grep -v SHA256SUMS) > SHA256SUMS)
printf 'version=9.9.9\nsha256sums=%s\n' "$(sha256sum "$T/nosig/SHA256SUMS" | cut -d' ' -f1)" > "$T/nosig.pin"
refused "a package with no .sig" "$T/nosig"
if command -v rpmsign >/dev/null; then
    release "$T/unsigned" unsigned
    refused "an unsigned RPM" "$T/unsigned"
else
    echo "test-fetch-agent-packages: no rpmsign here, the RPM cases are left to CI"
fi
echo "test-fetch-agent-packages: all checks passed"
