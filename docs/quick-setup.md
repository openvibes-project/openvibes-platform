# Quick setup

From a blank machine to an OpenVIBES appliance, a second host reporting to
it, and its first results in the web console.

You need:

- a machine or virtual machine for the appliance: x86_64, a disk of at least
  30 GB that the install erases, and 2 GB of RAM for up to 1,000 hosts
  ([sizing](sizing.md));
- a USB stick of at least 4 GB, unless it's a virtual machine;
- a second host to watch (Fedora, AlmaLinux, Rocky Linux, Debian, Ubuntu or
  Arch) that can reach the appliance, with sudo on it.

The appliance needs no internet: everything it installs is on the ISO.
Already running Docker or Podman? [Install with the container](container-setup.md)
instead.

## 1. Download the appliance

Each [release](https://github.com/openvibes-project/openvibes-platform/releases/latest)
links the appliance under **Appliance downloads**:
`openvibes-appliance-<version>.iso` (about 2.4 GB), with `SHA256SUMS` next
to it.

Checking the download is optional. With both files in one folder:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

On Windows, `Get-FileHash openvibes-appliance-<version>.iso` prints the hash
to compare with the line in `SHA256SUMS`. `SHA256SUMS.asc` signs the list
with the OpenVIBES package key
([`openvibes.gpg`](https://openvibes-project.github.io/openvibes.gpg),
fingerprint `710A D8AF B7AF E6E8 64C0 CDC4 E134 BAF3 7786 DA36`).

Then write the ISO to the USB stick with an image writer (Fedora Media
Writer, balenaEtcher, or Rufus in DD image mode), or attach it to the
virtual machine as its CD/DVD drive.

## 2. Install

Boot the machine from the USB stick. **Install OpenVIBES** starts by itself
after 3 seconds, and five screens follow:

- **Keyboard:** pick your layout. It applies at once, so the password below
  is typed in it.
- **Disk:** the disk to install on. Disks under 30 GB can't be picked.
- **Administrator:** your name and a password of at least 12 characters,
  typed twice. This is the account you sign in with, at the machine and
  over SSH.
- **Network:** DHCP, with the address it handed out, or a fixed address you
  type. DNS and time servers can be your own. All of it can be changed later
  under Appliance.
- **Confirm:** nothing is written until you type `erase` and the disk's
  name.

The install then runs by itself and restarts. Remove the USB stick when the
confirm screen says so.

## 3. Setup

Sign in as the administrator, at the machine or over SSH
(`ssh NAME@APPLIANCE`). Both land in the OpenVIBES admin screens, never a
shell, and the first time they open on **Install**.

Setup offers **Quick install** (ingest, console, distribution,
vulnerabilities and rules, with OpenVIBES' own CA and the default ports)
and **Choose what to install** (three steps: names, ports, review; use it
for other ports or another SSH port). The defaults are right for a first install: choose
**Quick install**, change **Host name** to the name browsers will use for
the appliance, and choose `Install`. Setup shows each step as it runs: packages, PostgreSQL,
database, CA, certificates, console, services, firewall, baseline rules
and readiness. The agent is never installed on the appliance itself. If a step fails, fix the cause and press `Enter` (Try
again) to continue from it.

**No certificate questions.** OpenVIBES makes its own CA for the agents and
keeps its root key on the appliance (readable by root only), so there is
no key file to move. The console gets a self-signed certificate of its
own. To use your own CA or one from your company's PKI later, open
Maintenance › Certificates › Replace the agent CA.

**Internet lookups (optional, off).** The assistant can look up public
security references (level 1) and search the web through your own SearXNG
(level 2). Turn them on in the console under Settings, Assistant; each
switch shows what leaves your network. See the
[admin guide](components/openvibes-admin.md#assistant-internet-lookups-risk-levels).

The last screen shows, once:

- the console address and the `admin` password: **write the password down**;
- the console certificate's SHA-256, to check the browser's warning
  against;
- what to do next: sign in, set your own password, then add hosts from the
  console (Enrollment).

Details: [`openvibes-admin.md`](components/openvibes-admin.md) (the Install
screens) and [`appliance-iso.md`](components/appliance-iso.md).

## 4. Add a second host

In the console (step 5 has how to sign in), open **Settings**, then the
**Enrollment** tab. Under
**Add a host**:

- **Download install package** is a zip for Linux and Windows that needs no
  internet. Extract it on the host (without `unzip`:
  `python3 -m zipfile -e openvibes-agent-install.zip .`), then run
  `sudo sh install-linux.sh`, or double-click `install-windows.cmd`;
- **CLI install** shows one line for Linux and one for Windows PowerShell (as
  administrator) to copy and paste. The host needs the internet for these.

Both check that they talk to your platform before they trust it. On Linux
they end with `enrolled as agent.…`.

Agents connect to the platform's IP address, shown on the same page. Keep it
fixed: a static address, or a reservation in your router.

Both carry the platform's standing token, which never expires and enrolls any
number of hosts: keep them private, and revoke the token under Enrollment if
one leaks.

## 5. See it in the console

Open `https://HOSTNAME` and sign in as `admin`. The browser warns about the
certificate: it is self-signed. Compare its SHA-256 with the one the last
Setup screen showed, then accept it. To stop the warning, give the console
a certificate your browsers already trust: in the admin screens (step 3),
Maintenance › Certificates › Web certificate (paste or pick it and its
key, or a .p12). Agents keep the agent CA's.

- **Hosts:** both hosts; each host's Details say whether its threat alarms
  are on (eBPF or audit), and if not, why and the command that fixes it.
- **Vulnerabilities:** each host's packages matched against the Fedora
  advisories. The vulnerability service checks a feed at startup if a host
  already reports that release, or when the first inventory for a new
  release arrives. Results appear after that check completes.
- **Compliance:** findings from the baseline rules, which Install publishes.
- **Alarms:** threat alarms (for example a web server starting a shell)
  appear within seconds of the program start.

## Ports

| Port | Service | Opened by Setup's Firewall step |
|---|---|---|
| 443 (or the first free from 8443) / tcp | console | yes |
| 18423 / tcp | ingest (agents) | yes |
| 18424 / tcp | distribution (agent rules) | yes |
| 514 / udp | netlog (network device events) | **no**: open it yourself if you add a router; Install warns when firewalld has it closed |

The Firewall step also opens the SSH port (22 unless you change it on the
Ports screen) and closes every other port.

## Optional: alarms from a UniFi gateway

1. Open UDP 514 on this host's firewall. Maintenance › Ports and addresses
   shows Network devices (514/udp) but does not open it; the screen to do so
   is [#494](https://github.com/openvibes-project/openvibes-platform/issues/494).
2. Register the gateway. The console screen for this is
   [#384](https://github.com/openvibes-project/openvibes-platform/issues/384);
   until it ships, the gateway cannot be registered from a screen.
3. In UniFi Network: Settings → Control Plane → Integrations → Activity
   Logging (Syslog) → **SIEM Server**. Set this host's address and port 514,
   and tick at least *Security Detections*.
4. IPS/IDS detections now appear under **Alarms**.

## Next

- Other hosts: repeat step 4; **Hosts** lists them all.
- Check, repair, update or uninstall: Maintenance (Update, Repair,
  Uninstall).
- The console under your own name, behind a reverse proxy:
  [reverse-proxy.md](reverse-proxy.md).
- Services and configuration: the Services and Configuration tabs. Install
  added you to `openvibes-operators`; log in again before using them.
- Hosts without network access: the agent writes an export file; loading it
  into the platform has no screen yet
  ([#495](https://github.com/openvibes-project/openvibes-platform/issues/495)).
