# appliance ISO

The OpenVIBES appliance: a bootable installer ISO that turns a blank machine
into an AlmaLinux 10 server running the platform (#529). It works offline and in
the terminal only. Installing on an existing system (RPMs, offline kit) is a
separate path and doesn't change.

## What the person sees

1. The boot menu starts **Install OpenVIBES (AlmaLinux 10.2)** after 3 seconds.
   Esc shows the menu (media test, basic graphics, rescue).
2. If a disk already holds the appliance (a `/boot/openvibes-appliance`
   marker, found by mounting plain file systems read-only), a screen says so
   first. **Enter** restarts, so remove the USB stick first; **i** installs again.
3. Four OpenVIBES screens on console 8 (`packaging/appliance/openvibes-installer.py`,
   Python curses in the installer image, run from the kickstart's `%pre`):
   - **Keyboard:** the common layouts by name ("Swedish  se") and one
     **Other layout…** row, which opens every keymap (Esc goes back; #560).
     Typing a filter searches every keymap from either list. US is the
     default. The layout applies at once, so the password is typed in it,
     and the installed system keeps it.
   - **Disk:** every disk except the installer's own medium. Disks under 30 GB
     are greyed out with "30 GB is the minimum".
   - **Administrator:** name and password, typed twice, at least 12
     characters. The account is in `wheel`; root stays locked.
   - **Confirm:** nothing is written until `erase <disk>` is typed.
4. Anaconda installs unattended in text mode, then restarts. The person
   removes the USB stick (the confirm screen says so), signs in on
   OpenVIBES' sign-in screen (#565, not `login:`; three wrong passwords lock
   the account for 10 minutes), and lands in the admin TUI's Setup. There's no second password: on the appliance only,
   `/etc/sudoers.d/openvibes-appliance` lets `wheel` run
   `/usr/bin/openvibes-admin`, with no arguments, without one. Every other
   sudo still asks. The TUI runs as root and has a shell, so a program running
   as the administrator can reach root through it; that's the trade for one
   password at the console.
5. The installed system's firewall opens only SSH (and DHCPv6's replies):
   the kickstart removes AlmaLinux's cockpit service. Setup's Firewall step
   then opens exactly OpenVIBES' ports, 514/udp and the SSH port chosen on
   its Ports screen, and closes the rest (#561, `openvibes-admin.md`). The
   kickstart installs `policycoreutils-python-utils` for the `semanage` a
   new SSH port needs.
6. **SSH** (#562) lands in the same admin TUI, never a shell: the kickstart
   sets `ForceCommand /usr/libexec/openvibes/appliance-ssh`, which opens
   the TUI on a terminal, passes SFTP through to `sftp-server` (offline
   updates, #567) and refuses a command (`ssh host ls`) with "connect with
   ssh -t". Only the first account (`/etc/openvibes/first-account`, the
   administrator made at install) may use a password; every other account
   uses keys (`00-openvibes.conf`, a `Match User` block; Appliance settings › SSH keeps
   it that way).
7. **SELinux stays enforcing.** The sign-in screen runs in agetty's domain
   (`getty_t`), which AlmaLinux's policy doesn't let check a password, so
   the appliance loads the module `openvibes-signin`
   (`packaging/appliance/openvibes-signin.cil`, #728): `unix_chkpwd` in its
   own domain, faillock's records, the login audit messages, and `ip` for
   the address the screen shows. `openvibes-admin` ships it and its `%post`
   loads it on an appliance only (`/etc/openvibes/appliance`); the
   kickstart loads it on a new one, whose mark comes after the packages.
8. **Owners.** Anaconda leaves the OpenVIBES packages' files owned by root
   (their accounts come from the packages' sysusers entries), so
   `admin.toml` was `root:root` and Setup stopped at Database (#729). The
   kickstart's `%post` runs `rpm --restore` on them and fails the install
   if `rpm -V` still finds a wrong owner.

## The package source on the disk

The installer's repository stays on the installed system (#558) as
`/var/lib/openvibes-appliance/repo`, the dnf repository
`openvibes-appliance` (`/etc/yum.repos.d/openvibes-appliance.repo`). It holds
everything the kickstart installed, plus Setup's optional packages
(`openvibes-fetch`, and `openvibes-agent` for "Agent on this host"), with
their dependencies. Signatures are checked: AlmaLinux's key, the kit's key,
the project's key (the agent) and PGDG's key, all installed from the ISO
under `/etc/pki/rpm-gpg/RPM-GPG-KEY-openvibes-appliance*`.

- **Off by default** (`enabled=0`), so OS updates come from AlmaLinux's
  mirrors.
- **Setup uses it, and only it,** whenever the file exists
  (`--disablerepo=* --enablerepo=openvibes-appliance`): Packages,
  PostgreSQL, Try again, and a reinstall after Remove all work with no
  network. PGDG's repository package is never fetched there.
- **Remove everything keeps it:** it belongs to the appliance, not to Setup.
- **Ceiling:** the packages are as new as the ISO, until an update file
  replaces them (below).

## The update file

Each release's `openvibes-appliance-update-<version>.tar` (Decision #664,
#673) is this same package source, newer: `scripts/appliance-repo.sh` builds
it for both the ISO and the update file (the kit checked with its own
`install --check`, the kickstart's packages and Setup's optional ones
resolved against AlmaLinux's current repositories, `createrepo_c`).
`scripts/build-appliance-update.sh KIT_TAR OUT_DIR [EXTRA_DIR]` (in an
almalinux:10 container) writes `openvibes-appliance-update/` with `repo/`,
`VERSION` and `SHA256SUMS` over every file. The caller signs `SHA256SUMS`
(`SHA256SUMS.asc`, armoured, detached, the OpenVIBES package key), then
`--pack OUT_DIR` writes the tar. The appliance trusts it only through the key
it was installed with (#674), online or dropped over SFTP (#568).

CI's Appliance ISO job builds it after the ISOs, signs it with a throwaway
key, checks the signature, the checksums and that `repodata/repomd.xml`,
`openvibes-admin`, `openvibes-fetch` and `openvibes-agent` are in it, and
keeps it 7 days as the `appliance-update` artifact. Releases attach it once
they build EL10 packages (#613).

## Interfaces

- `packaging/appliance/openvibes-appliance.ks`: the kickstart. `%include
  /tmp/openvibes-choice.ks` takes the screens' answers (`keyboard`, `ignoredisk`,
  `clearpart`, `autopart`, `bootloader`, and `user` with an SHA-512 hash from
  `openssl passwd -6`). Everything else is fixed here.
- `openvibes-installer.py [--console N] 3>OUT`: writes those lines to file
  descriptor 3, which the caller opens on OUT. It exits 0. It exits 1 when the person powers off from the first screen.
  `--self-test` checks the name, password and kickstart rules.
- `scripts/build-appliance-iso.sh KIT_TAR OUT_ISO [EXTRA_DIR]` (as root in `almalinux:10`):
  - starts from AlmaLinux's minimal ISO, checked against its signed checksums;
  - resolves the installer repository (`/openvibes-repo`) from the kit,
    `EXTRA_DIR` (Setup's optional packages, which the kit leaves out: CI
    puts the run's EL10 `openvibes-fetch` and the released agent there) and
    AlmaLinux's current
    repositories (#546), with Setup's optional packages added (#558);
  - puts the package keys in `/openvibes-keys`;
  - adds the kickstart and the screens, and edits both boot menus;
  - with `OPENVIBES_ISO_MODEL`, adds the assistant's model as
    `/openvibes-model/<file>` (see below).

## Two ISOs

The appliance ships as two ISOs, chosen when downloading (#553, #559):
**OpenVIBES appliance**, and **OpenVIBES appliance with assistant**, which
also carries the assistant's model (about 2.7 GB more). Both come from the
same build script. The one with the assistant needs
`OPENVIBES_ISO_MODEL=<the pinned model file>`.

On that ISO, the kickstart copies the model into `/var/lib/openvibes-offline/`
(0444 root), the same place the offline kit stages it. When the assistant
is turned on, Setup's Assistant model step installs it from there,
checked against the pin, with no download. Then it removes the staged
copy. If the assistant is declined, the copy stays until it is turned on.
The plain ISO stages nothing, and Setup downloads the model when the
assistant is turned on.

## Configuration

- `OPENVIBES_ISO_TEST=1` builds the CI test variant. The boot line gets
  `openvibes.unattended` (the screens are skipped, and `test-install.ks`
  supplies the disk, a user and a boot check) and a serial console.
- `OPENVIBES_ISO_MODEL=FILE` builds the ISO with the assistant. FILE must be
  the file `packaging/llm/model.pin` names, with its SHA-256. Anything else
  stops the build.
- `OPENVIBES_KEY_FINGERPRINT` is the kit's package key, which CI's test kit
  uses.

## Failure behaviour

- If the screens fail or the person powers off, `%pre` fails, and Anaconda
  stops before any disk is touched.
- Without a disk of 30 GB or more, the disk screen says so and offers nothing.
- `%post` refuses a system with no administrator in `wheel`. The screens
  always create one, so this only guards against a broken kickstart.
- `%post` also fails the install if the sign-in module doesn't install, or
  if an OpenVIBES file still has the wrong owner after `rpm --restore`.
- If `openvibes-admin`'s `%post` can't load the sign-in module on an
  appliance, it says so and goes on: the console sign-in then refuses every
  password, and SSH still works.
- A machine that boots the installer again after the install (the stick
  left in, or BIOS boot order) gets the "already installed" screen, not the
  keyboard screen.

## How to test

- `python3 -I packaging/appliance/openvibes-installer.py --self-test`.
- CI builds the ISO and the test ISO on every change to them. Each build
  first checks its kickstart with AlmaLinux 10's `ksvalidator -v RHEL10`
  (the screens' `%include` replaced by sample lines) and stops on a line
  Anaconda would refuse.
- `lab appliance --run <CI run>` in openvibes-lab installs the test ISO
  unattended on BIOS and UEFI and waits for the boot check. That check also
  installs `openvibes-fetch` and `openvibes-agent` from the appliance's own
  source only, with signatures checked (#558), and checks that the sign-in
  module is loaded and `admin.toml` is in group `openvibes-admin`.
- `scripts/check-rpm.sh` compiles the sign-in module against the policy and
  checks that it is not loaded on a host that is not an appliance.
- The sign-in itself (#728) was tested in a lab VM with SELinux enforcing:
  the account typed with `virsh send-key` signs in and opens the TUI, a
  wrong password is refused and counted by faillock, and
  `ausearch -m avc` shows no denial.
- The interactive screens are tested in a lab VM, by sending keys with
  `virsh send-key` and checking each screen with `virsh screenshot`.
