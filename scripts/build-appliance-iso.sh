#!/usr/bin/env bash
# Builds the appliance installer ISO: AlmaLinux 10's minimal ISO with the
# OpenVIBES kickstart and the AlmaLinux 10 offline kit added. xorriso does it
# directly (the ISO's EFI boot image is a hidden partition that lorax's
# mkksiso 40 cannot carry over: xorriso refuses its boot image #2). Run it as
# root in an almalinux:10 container, with network access to
# repo.almalinux.org.
# Usage: build-appliance-iso.sh KIT_TAR OUT_ISO [EXTRA_DIR]
#   KIT_TAR    openvibes-platform-<v>-offline-el10.tar (signed)
#   EXTRA_DIR  Setup's optional packages, which the kit leaves out (#558):
#              openvibes-fetch (EL10) and openvibes-agent; one missing is
#              said, and Setup then needs the internet for it
# OPENVIBES_ISO_MODEL=FILE builds "OpenVIBES appliance with assistant" (#559,
# decision #553): the pinned model file (packaging/llm/model.pin), checked
# against its SHA-256 here, goes on the ISO and the kickstart stages it for
# Setup, which installs it with no download. Without it, the plain ISO.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[[ $# == 2 || $# == 3 ]] || { echo "usage: $0 KIT_TAR OUT_ISO [EXTRA_DIR]" >&2; exit 2; }
kit_tar=$(realpath "$1") out=$(realpath -m "$2") extra_dir=${3:+$(realpath "$3")}
[[ $(. /etc/os-release && echo "$ID:${VERSION_ID%%.*}") == almalinux:10 ]] || { echo "this is not an almalinux:10 container" >&2; exit 1; }

model=${OPENVIBES_ISO_MODEL:+$(realpath "$OPENVIBES_ISO_MODEL")}
if [[ -n $model ]]; then
    # shellcheck source=../packaging/llm/model.pin
    . "$ROOT/packaging/llm/model.pin"
    [[ ${model##*/} == "$LLM_MODEL_FILE" ]] || { echo "OPENVIBES_ISO_MODEL must be the pinned $LLM_MODEL_FILE, not ${model##*/}" >&2; exit 1; }
    [[ $(sha256sum "$model" | cut -d ' ' -f1) == "$LLM_MODEL_SHA256" ]] || { echo "$model does not match the pinned SHA-256 $LLM_MODEL_SHA256" >&2; exit 1; }
fi

dnf -y install xorriso mtools isomd5sum gnupg2 curl tar createrepo_c pykickstart >/dev/null
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# 1. AlmaLinux's minimal ISO, checked against the signed checksum list.
base=https://repo.almalinux.org/almalinux/10/isos/x86_64
iso=AlmaLinux-10-latest-x86_64-minimal.iso
curl -sSfo "$work/CHECKSUM" "$base/CHECKSUM"
export GNUPGHOME=$work/gnupg; mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --import /etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10
gpg --batch --verify "$work/CHECKSUM" 2>&1 | grep -q 'Good signature' || { echo "AlmaLinux's CHECKSUM is not signed by its key" >&2; exit 1; }
curl -sSfo "$work/$iso" "$base/$iso"
want=$(sed -n "s/^SHA256 ($iso) = //p" "$work/CHECKSUM")
[[ -n $want ]] || { echo "no checksum for $iso in AlmaLinux's CHECKSUM" >&2; exit 1; }
[[ $(sha256sum "$work/$iso" | cut -d ' ' -f1) == "$want" ]] || { echo "$iso does not match its checksum" >&2; exit 1; }

# 2. The package source: the kit, checked, and everything the installed
# system gets, in one repository (scripts/appliance-repo.sh).
bash "$ROOT/scripts/appliance-repo.sh" "$kit_tar" "$work" ${extra_dir:+"$extra_dir"}

# 3. The new ISO. The kickstart is found by its place on the disk; the
# kernel lines of both boot menus (and the copy inside the EFI boot image)
# name it.
label=$(xorriso -indev "$work/$iso" -pvd_info 2>&1 | sed -n "s/^Volume Id *: *//p")
[[ -n $label ]] || { echo "no volume id in $iso" >&2; exit 1; }
ksarg="inst.ks=hd:LABEL=$label:/openvibes-appliance.ks inst.text"
ks=$ROOT/packaging/appliance/openvibes-appliance.ks
# OPENVIBES_ISO_TEST=1 builds the CI test variant (never released): the same
# ISO, but the installer runs by itself on a serial console, from the
# kickstart plus test-install.ks (disk, user, power off, a boot check). The
# CI kit carries no model package, so that one is left out.
if [[ -n ${OPENVIBES_ISO_TEST:-} ]]; then
    ksarg="$ksarg openvibes.unattended console=ttyS0,115200n8"
    ks=$work/test.ks
    sed -e '/^reboot /d' -e '/^openvibes-llm-model$/d' "$ROOT/packaging/appliance/openvibes-appliance.ks" > "$ks"
    cat "$ROOT/packaging/appliance/test-install.ks" >> "$ks"
fi
# Anaconda stops at a line it does not know (gnupg2 outside %packages
# did). Check the kickstart as AlmaLinux 10 reads it, the screens' %include
# standing in as the lines they write.
sed 's|^%include /tmp/openvibes-choice.ks$|keyboard --vckeymap=us\nignoredisk --only-use=vda\nclearpart --all --initlabel --drives=vda\nautopart|' "$ks" > "$work/check.ks"
ksvalidator -v RHEL10 "$work/check.ks" || { echo "the kickstart does not pass ksvalidator" >&2; exit 1; }
# The model (OPENVIBES_ISO_MODEL) as /openvibes-model/FILE; the plain ISO has
# no such folder, so the kickstart stages nothing.
model_map=()
[[ -z $model ]] || model_map=(-map "$model" "openvibes-model/$LLM_MODEL_FILE")
mkdir "$work/boot"
xorriso -osirrox on -indev "$work/$iso" -extract /EFI/BOOT/grub.cfg "$work/boot/efi-grub.cfg" \
    -extract /boot/grub2/grub.cfg "$work/boot/grub.cfg" -extract_boot_images "$work/boot/images" >/dev/null 2>&1
ls -l "$work/boot/images"
efi=$(find "$work/boot/images" -type f -name '*uefi*' | head -n 1)
[[ -n $efi ]] || { echo "no EFI boot image found in $iso" >&2; exit 1; }
for f in efi-grub.cfg grub.cfg; do
    # Straight to the installer: "Install" (entry 0, not the slow media test)
    # after a 3-second countdown; Esc during it shows the menu (rescue, basic
    # graphics).
    sed -i -E -e 's/^set default="[0-9]+"/set default="0"/' -e 's/^set timeout=[0-9]+/set timeout=3\nset timeout_style=countdown/' "$work/boot/$f"
    grep -q '^set timeout_style=countdown' "$work/boot/$f" || { echo "no timeout to shorten in $f" >&2; exit 1; }
    # The install entries say what they install: "Install OpenVIBES (AlmaLinux 10.2)".
    sed -i -E "/^[[:space:]]*menuentry / s/([Ii]nstall) AlmaLinux ([0-9.]+)/\1 OpenVIBES (AlmaLinux \2)/" "$work/boot/$f"
    grep -q "^menuentry 'Install OpenVIBES (AlmaLinux" "$work/boot/$f" || { echo "no install entry to rename in $f" >&2; exit 1; }
    sed -i -E "/^[[:space:]]*linux(efi)?[[:space:]]/ s|\$| $ksarg|" "$work/boot/$f"
    grep -q "$ksarg" "$work/boot/$f" || { echo "no kernel line to extend in $f" >&2; exit 1; }
done
cp "$work/boot/efi-grub.cfg" "$work/boot/efi-image-grub.cfg"
chmod u+w "$efi"
mcopy -o -i "$efi" "$work/boot/efi-image-grub.cfg" ::EFI/BOOT/grub.cfg

# The original BIOS boot (El Torito image and GRUB2 boot sector) is replayed.
# Its UEFI entry points at a hidden partition xorriso cannot replay (a SORRY
# it reports, so exit values below FAILURE are tolerated); the edited EFI
# image is added again as an appended partition and a new UEFI entry.
xorriso -return_with FAILURE 32 -indev "$work/$iso" -outdev "$out" \
    -boot_image any replay \
    -boot_image any appended_part_as=gpt \
    -append_partition 2 C12A7328-F81F-11D2-BA4B-00A0C93EC93B "$efi" \
    -boot_image any next \
    -boot_image any efi_path=--interval:appended_partition_2:all:: \
    -boot_image any platform_id=0xef \
    -update "$work/boot/efi-grub.cfg" /EFI/BOOT/grub.cfg \
    -update "$work/boot/grub.cfg" /boot/grub2/grub.cfg \
    -map "$work/repo" openvibes-repo \
    -map "$work/keys" openvibes-keys \
    "${model_map[@]}" \
    -map "$ks" openvibes-appliance.ks \
    -map "$ROOT/packaging/appliance/openvibes-installer.py" openvibes-installer.py \
    -commit
# Show the boot entries of the result: BIOS and UEFI must both be there.
report=$(xorriso -indev "$out" -report_el_torito plain 2>&1)
echo "$report" | grep -E "El Torito|Boot|efi" || true
for platform in BIOS UEFI; do
    echo "$report" | grep -q "El Torito boot img .*$platform" || { echo "the ISO has no $platform boot entry" >&2; exit 1; }
done
# The kit and the kickstart must really be in the result (a tolerated SORRY
# could hide a half-added kit).
xorriso -indev "$out" -find /openvibes-repo/repodata -name repomd.xml 2>&1 | grep -q repomd.xml || { echo "the ISO has no installer repository" >&2; exit 1; }
xorriso -indev "$out" -find /openvibes-appliance.ks 2>&1 | grep -q openvibes-appliance.ks || { echo "the ISO has no kickstart" >&2; exit 1; }
xorriso -indev "$out" -find /openvibes-keys -name 'RPM-GPG-KEY-openvibes-appliance-pgdg' 2>&1 | grep -q pgdg || { echo "the ISO has no package keys" >&2; exit 1; }
if [[ -n $model ]]; then
    xorriso -indev "$out" -find /openvibes-model -name "$LLM_MODEL_FILE" 2>&1 | grep -q "$LLM_MODEL_FILE" || { echo "the ISO has no model" >&2; exit 1; }
fi
implantisomd5 "$out" >/dev/null
ls -l "$out"
