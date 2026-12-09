# The OpenVIBES appliance installer (AlmaLinux 10), terminal only (#549).
#
# Before anything is written, OpenVIBES screens (openvibes-installer.py, from
# %pre below) ask for what is yours: the keyboard, the disk (erased only after
# "erase <disk>" is typed) and the administrator (name and password; in wheel,
# root stays locked). Their answers are %include'd; everything else is decided
# here and Anaconda installs unattended in text mode. The OpenVIBES packages
# and PostgreSQL 17 come from this disk; nothing is downloaded. After the
# restart the administrator logs in, lands in the admin TUI and finishes with
# Setup.

lang en_US.UTF-8
text
%include /tmp/openvibes-choice.ks
timezone UTC --utc
network --bootproto=dhcp --activate --onboot=yes
rootpw --lock
selinux --enforcing
# Only SSH (and DHCPv6's replies) until Setup opens OpenVIBES' ports and
# closes everything else (#561); AlmaLinux would open cockpit too.
firewall --enabled --ssh --remove-service=cockpit
services --enabled=sshd,chronyd,NetworkManager,firewalld
reboot --eject

# The installer's repository on this disk: every package the system gets,
# current and consistent (the build script resolves it, #546).
repo --name=openvibes --baseurl=file:///run/install/repo/openvibes-repo

%packages
@^minimal-environment
chrony
firewalld
# faillock for the console sign-in (#565).
authselect
# semanage: Setup labels a new SSH port for SELinux (#561).
policycoreutils-python-utils
NetworkManager
sudo
# gpgv and tar check and unpack an update file (#674).
gnupg2
tar
openvibes-admin
openvibes-console
openvibes-ingest
openvibes-distribution
openvibes-vulns
openvibes-signer
openvibes-llm
openvibes-llm-model
openvibes-rules-*
postgresql17-server
%end

# The screens run on console 8 (TERM=linux: Anaconda's own is tmux's, which
# the installer image has no description of; LC_ALL=C.UTF-8 for the dots and
# arrows); their answers go to /tmp/openvibes-choice.ks.
# The CI test ISO (openvibes.unattended) brings its own disk and user lines.
%pre --erroronfail
if grep -qw openvibes.unattended /proc/cmdline; then
    echo "keyboard --vckeymap=us" > /tmp/openvibes-choice.ks
else
    TERM=linux LC_ALL=C.UTF-8 python3 -I /run/install/repo/openvibes-installer.py --console 8 3>/tmp/openvibes-choice.ks || exit 1
    chvt 1
fi
%end

# The installer's repository stays on the disk as the appliance's package
# source (#558), with the keys that sign it: Setup, Try again and a reinstall
# after Remove install from it with no network (openvibes-admin enables it
# for those, and only those; it is off for everything else, so OS updates
# come from AlmaLinux's mirrors).
%post --nochroot --erroronfail
set -e
dest=/mnt/sysimage/var/lib/openvibes-appliance
install -d -m 0755 "$dest"
cp -a /run/install/repo/openvibes-repo "$dest/repo"
for key in /run/install/repo/openvibes-keys/*; do
    install -m 0644 "$key" "/mnt/sysimage/etc/pki/rpm-gpg/${key##*/}"
done
cat > /mnt/sysimage/etc/yum.repos.d/openvibes-appliance.repo <<'REPO'
# The appliance's own package source: the installer's repository (#558).
[openvibes-appliance]
name=OpenVIBES appliance (from the installer)
baseurl=file:///var/lib/openvibes-appliance/repo
enabled=0
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10 file:///etc/pki/rpm-gpg/RPM-GPG-KEY-openvibes-appliance file:///etc/pki/rpm-gpg/RPM-GPG-KEY-openvibes-appliance-packages file:///etc/pki/rpm-gpg/RPM-GPG-KEY-openvibes-appliance-pgdg
REPO
chmod 0644 /mnt/sysimage/etc/yum.repos.d/openvibes-appliance.repo
# "OpenVIBES appliance with assistant" (#559) carries the pinned model:
# staged where the offline kit stages it, so Setup's Assistant model step
# installs it (checked against the pin) with no download, then removes it.
if [ -d /run/install/repo/openvibes-model ]; then
    install -d -m 0755 /mnt/sysimage/var/lib/openvibes-offline
    for model in /run/install/repo/openvibes-model/*; do
        install -m 0444 "$model" "/mnt/sysimage/var/lib/openvibes-offline/${model##*/}"
    done
fi
%end

%post --erroronfail
# Anaconda leaves the files of the OpenVIBES packages owned by root:
# their accounts come from the packages' sysusers entries, and the owners
# were not applied (admin.toml root:root, so Setup stopped at Database,
# #729). Put every owner and mode back as the packages declare them; fail
# the install if an owner is still wrong.
rpm --restore $(rpm -qa --qf '%{NAME}\n' 'openvibes-*')
wrong=$(rpm -V --nofiledigest --nosize --nomtime --nolinkto --nocaps $(rpm -qa --qf '%{NAME}\n' 'openvibes-*') |
    awk 'substr($1, 6, 2) ~ /[UG]/') || :
[ -z "$wrong" ] || { echo "OpenVIBES files with the wrong owner: $wrong" >&2; exit 1; }

# The login runs the TUI through sudo, so a normal user must be in wheel
# (root is locked). Fail loudly now rather than leave an unusable box.
admins=$(getent group wheel | cut -d: -f4)
ok=
for u in $(awk -F: '$3 >= 1000 && $3 < 60000 {print $1}' /etc/passwd); do
    case ",$admins," in *",$u,"*) ok=${ok:-$u} ;; esac
done
[ -n "$ok" ] || { echo "No administrator: tick 'Make this user administrator' when creating the user." >&2; exit 1; }

# This host is the appliance: the admin TUI shows System and Log out.
install -d -m 0755 /etc/openvibes
: > /etc/openvibes/appliance
# The console sign-in below checks passwords in agetty's SELinux domain
# (#728): openvibes-admin's own %post loads this module on an appliance,
# but ran before the mark above.
semodule -s targeted -X 200 -i /usr/share/selinux/packages/targeted/openvibes-signin.cil ||
    { echo "the SELinux module openvibes-signin did not install" >&2; exit 1; }
# Automatic updates as shipped (#675): the hourly timer follows
# Appliance settings › Updates (both on, security fixes, 03:00–05:00).
systemctl enable openvibes-auto-update.timer

# SSH (#562): only the first account may sign in with a password; every
# other account uses keys. System > SSH rewrites this file the same way.
printf '%s\n' "$ok" > /etc/openvibes/first-account
chmod 0644 /etc/openvibes/first-account
cat > /etc/ssh/sshd_config.d/00-openvibes.conf <<EOF
# Written by OpenVIBES (System > SSH). Do not edit.
PubkeyAuthentication yes
PasswordAuthentication no
Match User $ok
    PasswordAuthentication yes
EOF
chmod 0600 /etc/ssh/sshd_config.d/00-openvibes.conf

# Every SSH session opens the admin TUI, never a shell; SFTP still works,
# for offline updates (#567). The Match block above ends with its file.
install -d -m 0755 /usr/libexec/openvibes
cat > /usr/libexec/openvibes/appliance-ssh <<'EOF'
#!/bin/sh
case "$SSH_ORIGINAL_COMMAND" in
    /usr/libexec/openssh/sftp-server | internal-sftp) exec /usr/libexec/openssh/sftp-server ;;
esac
if [ ! -t 0 ]; then
    echo "This appliance opens its admin menu only: connect with ssh -t." >&2
    exit 1
fi
exec sudo /usr/bin/openvibes-admin
EOF
chmod 0755 /usr/libexec/openvibes/appliance-ssh
cat > /etc/ssh/sshd_config.d/10-openvibes-tui.conf <<'EOF'
# The appliance: SSH opens the admin TUI (#562).
ForceCommand /usr/libexec/openvibes/appliance-ssh
EOF
chmod 0600 /etc/ssh/sshd_config.d/10-openvibes-tui.conf

# The console signs in on OpenVIBES' screen, not `login:` (#565): agetty
# runs `openvibes-admin signin` in login's place, which checks the password
# through PAM and hands the account to `login -f`; the hook below then
# opens the TUI, and Log out brings the sign-in screen back.
mkdir -p /etc/systemd/system/getty@.service.d
cat > /etc/systemd/system/getty@.service.d/openvibes-signin.conf <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --skip-login --noissue --login-program /usr/bin/openvibes-admin --login-options signin --noreset --noclear - ${TERM}
EOF
# Three wrong passwords lock an account for 10 minutes (faillock's defaults).
authselect enable-feature with-faillock

# The login is the admin TUI. Log out ends the session; if the TUI fails,
# the shell stays so the problem can be looked at.
cat > /etc/profile.d/openvibes-appliance.sh <<'EOF'
if [ -f /etc/openvibes/appliance ] && [ -t 0 ] && [ "$(id -u)" != 0 ] && [ -z "${OPENVIBES_NO_TUI:-}" ]; then
    sudo /usr/bin/openvibes-admin && exit
fi
EOF
chmod 0644 /etc/profile.d/openvibes-appliance.sh

# The login just asked for the password: the admin TUI opens without a
# second prompt (lime, 2026-11-10). Only that program with no arguments, only
# for wheel, only on the appliance; every other sudo still asks.
cat > /etc/sudoers.d/openvibes-appliance <<'EOF'
# The appliance's login opens the admin TUI without a second password.
%wheel ALL=(root) NOPASSWD: /usr/bin/openvibes-admin ""
EOF
chmod 0440 /etc/sudoers.d/openvibes-appliance
visudo -cqf /etc/sudoers.d/openvibes-appliance

# The installer's screens find this on /boot (a plain partition, no LVM) and
# say OpenVIBES is already installed when the USB stick was left in (#549).
date -u +%F > /boot/openvibes-appliance
%end
