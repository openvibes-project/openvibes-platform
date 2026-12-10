#!/usr/bin/env bash
# Fetches the agent release pinned in packaging/agent-release into
# target/agent-packages/<version>/ for the platform RPM (decision #706,
# #388), and refuses it unless:
#   - its SHA256SUMS has the pinned SHA-256;
#   - every file matches its line in SHA256SUMS;
#   - every RPM is signed, and every other package's .sig verifies, with the
#     OpenVIBES packages key (packaging/rpm/openvibes-packages.gpg).
# OV_AGENT_PACKAGES_FROM=<dir> takes the files from a folder instead of
# GitHub (an offline build); they are checked the same way. For
# scripts/test-fetch-agent-packages.sh: OV_AGENT_RELEASE_PIN,
# OV_PACKAGES_KEY and OV_AGENT_PACKAGES_OUT replace the pin, the key and
# target/agent-packages.
set -euo pipefail
cd "$(dirname "$0")/.."
pin=${OV_AGENT_RELEASE_PIN:-packaging/agent-release}
key=${OV_PACKAGES_KEY:-packaging/rpm/openvibes-packages.gpg}
version=$(sed -n 's/^version=//p' "$pin")
want=$(sed -n 's/^sha256sums=//p' "$pin")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $want =~ ^[0-9a-f]{64}$ ]] || {
    echo "fetch-agent-packages: $pin needs version=X.Y.Z and sha256sums=<64 hex>" >&2
    exit 1
}
for tool in curl sha256sum rpmkeys gpg; do
    command -v "$tool" >/dev/null || { echo "fetch-agent-packages: needs $tool" >&2; exit 1; }
done
out=${OV_AGENT_PACKAGES_OUT:-target/agent-packages}/$version
# Fetched and checked before (build-rpm.sh runs several times in CI): the
# same pinned SHA256SUMS and every file still matching it is enough.
if [[ -f $out/SHA256SUMS && $(sha256sum "$out/SHA256SUMS" | cut -d' ' -f1) == "$want" ]] &&
    (cd "$out" && sha256sum --quiet -c SHA256SUMS 2>/dev/null); then
    echo "$out"
    exit 0
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
base=https://github.com/openvibes-project/openvibes-agent/releases/download/v$version
get() {
    if [[ -n ${OV_AGENT_PACKAGES_FROM:-} ]]; then
        cp -- "$OV_AGENT_PACKAGES_FROM/$1" "$work/files/$1"
    else
        curl -fsSL --proto '=https' --retry 3 -o "$work/files/$1" "$base/$1"
    fi
}
mkdir -p "$work/files"
get SHA256SUMS
got=$(sha256sum "$work/files/SHA256SUMS" | cut -d' ' -f1)
[[ $got == "$want" ]] || {
    echo "fetch-agent-packages: SHA256SUMS of agent $version is $got, pinned $want" >&2
    exit 1
}
names=$(cut -d' ' -f3- "$work/files/SHA256SUMS")
for name in $names; do
    [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || {
        echo "fetch-agent-packages: odd name in SHA256SUMS: $name" >&2
        exit 1
    }
    get "$name"
done
(cd "$work/files" && sha256sum --quiet -c SHA256SUMS)
mkdir -p "$work/rpmdb" "$work/gnupg"
chmod 700 "$work/gnupg"
rpmkeys --dbpath "$work/rpmdb" --import "$key"
gpg --homedir "$work/gnupg" --batch --quiet --import "$key"
for name in $names; do
    file=$work/files/$name
    case $name in
        *.rpm)
            # --checksig passes an unsigned package; require a signature
            # line that checks out ("Signature, key ID" up to RPM 4,
            # "signature, key fingerprint" from RPM 6). grep reads it all
            # (no -q): stopping at the first match can kill rpmkeys with
            # SIGPIPE, which pipefail takes for a failure.
            rpmkeys --dbpath "$work/rpmdb" --checksig -v "$file" |
                grep -iE 'signature, key (id|fingerprint):? *[0-9a-f]+: OK' >/dev/null || {
                echo "fetch-agent-packages: $name is not signed" >&2
                exit 1
            }
            rpmkeys --dbpath "$work/rpmdb" --checksig "$file" >/dev/null
            ;;
        *.sig) ;;
        *)
            [[ -f $file.sig ]] || { echo "fetch-agent-packages: $name has no .sig" >&2; exit 1; }
            gpg --homedir "$work/gnupg" --batch --quiet --verify "$file.sig" "$file" 2>/dev/null || {
                echo "fetch-agent-packages: $name.sig does not verify" >&2
                exit 1
            }
            ;;
    esac
done
rm -rf -- "$out"
mkdir -p "$out"
cp -- "$work"/files/* "$out/"
echo "$out"
