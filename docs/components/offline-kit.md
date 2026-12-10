# offline kit

The platform's packages and their whole AlmaLinux 10 dependency closure in
one signed tar, `openvibes-platform-<version>-offline-el10.tar` (x86_64): the
package source the appliance ISO is built from (`scripts/appliance-repo.sh`,
[appliance-iso.md](appliance-iso.md)). The kit still carries an installer and
a README from when it was a product of its own; nothing runs them now, and
#733 removes them. Spec: `docs/superpowers/specs/2026-10-09-model-download-and-offline-kit-design.md`
§4, §5.

## Contents (`openvibes-offline/`)

| Path | What |
|---|---|
| `install` | the POSIX sh installer (`packaging/offline/install`, version and target filled in at build time; unused, #733) |
| `README.txt` | the steps, the key fingerprint, a note on sources (`packaging/offline/README.txt.in`; unused, #733) |
| `openvibes.gpg` | the OpenVIBES package key (`packaging/rpm/openvibes-packages.gpg`) |
| `packages/` | the signed OpenVIBES packages (admin, console, ingest, distribution, vulns, signer), the `openvibes-rules-*` packages, PostgreSQL 17 from the PostgreSQL project (`postgresql17-server`, with its key as `pgdg.gpg`; AlmaLinux 10 carries 16), and the full `--alldeps` closure of AlmaLinux packages (base-image packages included, so an older point release gets the newer libraries it needs); `repodata/` from `createrepo_c` |
| `SHA256SUMS`, `SHA256SUMS.asc` | every file in the kit; a detached signature by the package key |
| `LICENSES/distribution-packages.txt` | name, licence, source RPM and the distribution's source address (`https://git.almalinux.org/rpms/<source>`) of each bundled package (GPL source offer) |

Size: about 95 MB.

## Building

`scripts/build-offline-kit.sh RPM_DIR OUT_DIR el10` runs as root in a clean
`almalinux:10` container with network access and the checkout mounted (exactly one `openvibes-admin` RPM in `RPM_DIR`, else it fails; of the others the highest by `sort -V`). It builds a local repository of
the OpenVIBES packages, runs `dnf download --resolve --alldeps` for them and
`postgresql17-server` (nothing is dropped; it fails unless PostgreSQL is 17 or later), runs `createrepo_c`, and writes `README.txt`, `LICENSES/` and `SHA256SUMS`.
Signing is the caller's job: put `SHA256SUMS.asc` into `OUT_DIR/openvibes-offline/`
and run `build-offline-kit.sh --pack OUT_DIR el10` to write the tar. The
release workflow's `appliance-kit` job does this with the project key, for
the ISO; the kit is not published on its own.

## The installer

`install [--no-setup] [--check]`, as root (`--check` needs no
root):

1. The host must be AlmaLinux 10 on x86_64.
2. The kit is verified: `openvibes.gpg` must be the key with the built-in
   fingerprint (`KEY_FINGERPRINT`), `SHA256SUMS.asc` must be signed by it,
   every file must match `SHA256SUMS`, and nothing else may be in the kit. A
   temporary `GNUPGHOME` is used. `--check` stops here. Test hook:
   `OPENVIBES_KEY_FINGERPRINT` replaces the fingerprint (as in `install.sh`).
3. `dnf` installs the packages from the kit's repository only
   (`--disablerepo='*'`, `gpgcheck=1`), then runs `dnf upgrade` against the same
   repository, because `install` leaves installed packages alone: running the
   installer with a newer kit upgrades the platform and the AlmaLinux packages
   it needs, from the kit only. The OpenVIBES packages are checked against the key
   verified in step 2 (re-exported from the temporary keyring; dnf adds it to the
   rpm keys, as with an online install), AlmaLinux's against the host's
   `/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10` and PostgreSQL's against the
   kit's `pgdg.gpg` (missing: one-line failure).
4. Unless `--no-setup`, and when a person ran it under sudo on a terminal,
   Setup opens. The messages point to Setup (`sudo openvibes-admin`).

Errors are one line, `openvibes offline install: <what failed> (<what has
changed so far>)`; dnf's log is shown only on failure. Running it again with a
newer kit upgrades (the update path for an offline host).

## Failure behaviour

| Failure | Result |
|---|---|
| Another system or architecture | refused; nothing changed |
| Altered key, signature, checksum, extra or special files | refused before anything changes |
| dnf cannot install | dnf's last lines and "nothing changed" or what did |

## Testing

- `scripts/offline-kit-test-kit.sh RPM_DIR OUT_DIR el10` builds a kit signed
  with a throwaway key (re-signing the RPMs with it; needs podman and network)
  and writes the key's fingerprint to `OUT_DIR/fingerprint`, the key to
  `test-key.asc` (`OPENVIBES_TEST_KEY` reuses it for a second kit) and the
  bad-signature kit to `bad-signature.tar`.
- CI's `offline-kit-el10` job builds that kit from the pull request's
  AlmaLinux 10 RPMs (it fails when PostgreSQL 17 is missing), and the
  `appliance-iso` job builds both ISOs from it; the lab installs the test ISO
  (`lab appliance`). The installer itself has no test any more (#733).
