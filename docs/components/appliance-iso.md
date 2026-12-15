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
   first: **Restart** (remove the USB stick first) or **Install again**.
3. Five OpenVIBES screens on console 8 (`packaging/appliance/openvibes-installer.py`,
   Python curses in the installer image, run from the kickstart's `%pre`), in
   the admin TUI's look (#742): the logo, the steps, rows, and the keys in a
   box, an 80x24 block in the middle of the console:
   - **Keyboard:** the common layouts by name ("Swedish  se") and one
     **Other layout…** row, which opens every keymap (Esc goes back; #560).
     Typing a filter searches every keymap from either list. US is the
     default. The layout applies at once, so the password is typed in it,
     and the installed system keeps it.
   - **Disk:** every disk except the installer's own medium. Disks under 30 GB
     are greyed out with "30 GB is the minimum".
   - **Administrator:** name and password, typed twice, at least 12
     characters. The account is in `wheel`; root stays locked.
   - **Network** (#742): **DHCP**, showing the address it handed out, or a
     **Fixed address** with its gateway, filled from what DHCP gave. **DNS
     from DHCP** can be unticked for one to three servers of your own.
     **Time servers** are empty for automatic (DHCP's, else AlmaLinux's
     pool). Values are checked as they are typed, by the TUI's rules, and
     Next goes back to one that is wrong. With more than one wired port, a
     **Network port** row picks one; it starts on the port DHCP answered on.
     No cable or no answer doesn't stop the install: Space on DHCP asks again.
     The time zone stays UTC; the host name is set in Setup.
   - **Confirm:** lists the answers; nothing is written until `erase <disk>`
     is typed.
4. Anaconda installs unattended in text mode, then restarts. Console 8
   stays on OpenVIBES' progress screen (`openvibes-progress.py`, started in
   the background by `%pre`, #790): Disk, Packages ("214 of 512 · NAME"),
   Bootloader, Settings and Restart, read from Anaconda's "Queue started"
   and "Installing NAME.ARCH (N/M)" lines in `/tmp/anaconda.log`. A crash
   file (`/tmp/anaconda-tb-*`) or a line with "error" on Anaconda's screen
   (`tmux capture-pane -t anaconda:main`) turns the step red, and Enter
   then shows Anaconda's screen (console 1) with the whole error. The person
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
   uses keys (`00-openvibes.conf`, a `Match User` block; Accounts › SSH sign-in keeps
   it that way).
7. **SELinux stays enforcing.** The sign-in screen runs in agetty's domain
   (`getty_t`), which AlmaLinux's policy doesn't let check a password, so
   the appliance loads the module `openvibes-signin`
   (`packaging/appliance/openvibes-signin.cil`, #728): `unix_chkpwd` in its
   own domain, faillock's records, the login audit messages, and `ip` for
   the address the screen shows. `openvibes-admin` ships it and its `%post`
   loads it on an appliance only (`/etc/openvibes/appliance`); the
   kickstart loads it on a new one, whose mark comes after the packages.
8. **Owners.** The packages create their accounts in `%pre`, because
   AlmaLinux 10's rpm would create them only after the files, leaving
   `admin.toml` `root:root` so Setup stopped at Database (#729; see
   [packaging.md](packaging.md)). The kickstart's `%post` fails the install
   if `rpm -V` finds an OpenVIBES file with the wrong owner.

## The package source on the disk

The installer's repository stays on the installed system (#558) as
`/var/lib/openvibes-appliance/repo`, the dnf repository
`openvibes-appliance` (`/etc/yum.repos.d/openvibes-appliance.repo`). It holds
everything the kickstart installed, plus Setup's optional packages
(`openvibes-fetch`), with its dependencies; never the agent, which is not
installed on the platform itself (Decision #750). Signatures are checked:
AlmaLinux's key, the kit's key, the project's key and PGDG's key, all installed from the ISO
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
`openvibes-admin` and `openvibes-fetch` are in it and `openvibes-agent` is
not, and
keeps it 7 days as the `appliance-update` artifact.

The release's Appliance update file job (`release.yml`) builds it from the
same kit and optional packages as the ISO, then
`scripts/sign-appliance-update.sh OUT_DIR PUBKEY` signs `SHA256SUMS` with the
project key, checks the signature with `gpgv` against
`packaging/rpm/openvibes-packages.gpg` alone (the key the appliance trusts),
checks every file and packs the tar. A tag attaches it to the GitHub release,
where `update-check` looks; a run by hand puts it in R2's `appliance/test/`
beside the test ISO, for a lab walk over the SFTP drop.

## Interfaces

- `packaging/appliance/openvibes-appliance.ks`: the kickstart. `%include
  /tmp/openvibes-choice.ks` takes the screens' answers (`keyboard`, `ignoredisk`,
  `clearpart`, `autopart`, `bootloader`, `user` with an SHA-512 hash from
  `openssl passwd -6`, `network`, and with time servers a `%post`). Everything
  else is fixed here.
- `openvibes-progress.py --console N`: the progress screen; `--self-test`
  checks its reading of the log and the screen.
- `openvibes-installer.py [--console N] 3>OUT`: writes those lines to file
  descriptor 3, which the caller opens on OUT. It exits 0. It exits 1 when the person powers off from the first screen.
  `--self-test` checks the name, password, network and kickstart rules. Its
  two modules lie beside it on the disk:
  - `openvibes_look.py`: the TUI's look in curses. It sets the Linux console's
    16-colour palette to the TUI's colours, and uses `»` and `•` where
    AlmaLinux's console font has no `▸` and `○`.
  - `openvibes_network.py`: the Network step. Anaconda turns automatic
    connections off, so it asks DHCP itself, on every port with a cable, from
    the first screen on: a NetworkManager connection that is not saved and is
    deleted again (`openvibes-probe-<port>`, 20 seconds at most). A fixed
    address writes DHCP's DNS servers, or your own, as fixed ones. Time
    servers are written as Appliance › Time writes them
    (`/etc/chrony.d/50-openvibes.conf`, the distribution's own sources
    commented out), so the TUI shows and changes both afterwards.
- `scripts/build-appliance-iso.sh KIT_TAR OUT_ISO [EXTRA_DIR]` (as root in `almalinux:10`):
  - starts from AlmaLinux's minimal ISO, checked against its signed checksums;
  - resolves the installer repository (`/openvibes-repo`) from the kit,
    `EXTRA_DIR` (Setup's optional packages, which the kit leaves out: CI
    puts the run's EL10 `openvibes-fetch` and the released agent there) and
    AlmaLinux's current
    repositories (#546), with Setup's optional packages added (#558);
  - puts the package keys in `/openvibes-keys`;
  - adds the kickstart and the screens, and edits both boot menus.

## Configuration

- `OPENVIBES_ISO_TEST=1` builds the CI test variant. The boot line gets
  `openvibes.unattended` (the screens are skipped, and `test-install.ks`
  supplies the disk, a user and a boot check) and a serial console.
- `OPENVIBES_KEY_FINGERPRINT` is the kit's package key, which CI's test kit
  uses.

## Failure behaviour

- If the screens fail or the person powers off, `%pre` fails, and Anaconda
  stops before any disk is touched.
- Without a disk of 30 GB or more, the disk screen says so and offers nothing.
- Without a wired port, a cable or a DHCP answer, the Network step says so
  and DHCP can still be chosen: the address comes when the network does, or is
  set in Appliance › Network.
- `%post` refuses a system with no administrator in `wheel`. The screens
  always create one, so this only guards against a broken kickstart.
- `%post` also fails the install if the sign-in module doesn't install, or
  if an OpenVIBES file has the wrong owner.
- If `openvibes-admin`'s `%post` can't load the sign-in module on an
  appliance, it says so and goes on: the console sign-in then refuses every
  password, and SSH still works.
- A machine that boots the installer again after the install (the stick
  left in, or BIOS boot order) gets the "already installed" screen, not the
  keyboard screen.

## How to test

- `python3 -I packaging/appliance/openvibes-installer.py --self-test` (the
  ISO build runs it first).
- CI builds the ISO and the test ISO on every change to them. Each build
  first checks its kickstart with AlmaLinux 10's `ksvalidator -v RHEL10`
  (the screens' `%include` replaced by sample lines) and stops on a line
  Anaconda would refuse.
- `lab appliance --run <CI run>` in openvibes-lab installs the test ISO
  unattended on BIOS and UEFI and waits for the boot check. That check also
  installs `openvibes-fetch` from the appliance's own source only, with
  signatures checked (#558), checks that `openvibes-agent` is not installed,
  and checks that the sign-in
  module is loaded and `admin.toml` is in group `openvibes-admin`.
- `scripts/check-rpm.sh` compiles the sign-in module against the policy and
  checks that it is not loaded on a host that is not an appliance.
- The sign-in itself (#728) was tested in a lab VM with SELinux enforcing:
  the account typed with `virsh send-key` signs in and opens the TUI, a
  wrong password is refused and counted by faillock, and
  `ausearch -m avc` shows no denial.
- The interactive screens are tested in a VM, by sending keys with
  `virsh send-key` and checking each screen with `virsh screenshot`. Without
  building an ISO: boot a released one's `/images/pxeboot` kernel in QEMU with
  `inst.stage2` on that ISO and `inst.ks` on a small FAT disk that holds the
  kickstart and the three Python files. For #742: a fixed address with own DNS
  and time servers, DHCP with own DNS on the second of two ports, a port with
  no DHCP, and a cable pulled and put back; then the installed system's
  NetworkManager and chrony files.
