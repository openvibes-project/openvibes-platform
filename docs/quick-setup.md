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
after 3 seconds, and four screens follow:

- **Keyboard:** pick your layout. It applies at once, so the password below
  is typed in it.
- **Disk:** the disk to install on. Disks under 30 GB can't be picked.
- **Administrator:** your name and a password of at least 12 characters,
  typed twice. This is the account you sign in with, at the machine and
  over SSH.
- **Confirm:** nothing is written until you type `erase` and the disk's
  name.

The install then runs by itself and restarts. Remove the USB stick when the
confirm screen says so.

## 3. Setup

Sign in as the administrator, at the machine or over SSH
(`ssh NAME@APPLIANCE`). Both land in the OpenVIBES admin screens, never a
shell, and the first time they open on **Setup**.

Setup offers **Quick install** (ingest, console, distribution,
vulnerabilities, rules and an agent on this host, with OpenVIBES' own CA
and the default ports) and **Choose what to install** (five steps: optional
parts, names, certificates, ports, review; use it for your own CA or
another SSH port). The defaults are right for a first install: enter the
hostname the other hosts will use to reach the appliance and choose
`Install`. Setup shows each step as it runs: packages, PostgreSQL,
database, CA, certificates, console, services, firewall, baseline rules,
agent and readiness. If a step fails, fix the cause and press `Enter` (Try
again) to continue from it.

**The CA's root key.** With OpenVIBES' own CA (the default), Setup writes
the root key once to the *Root key file*, by default
`~/openvibes-root-ca.key`, and keeps no other copy. It's the only way to
issue a new intermediate certificate later, so copy it to offline storage,
for example with `sftp NAME@APPLIANCE`, and then delete it from the
appliance. Without it, a new CA means re-enrolling every agent.

**Your own CA.** Choose what to install, step 3, makes a request for your
CA to sign and also saves it as `~/openvibes-intermediate.csr`. It's
public, and OpenVIBES removes it once the CA is installed.

**The assistant (optional, early beta).** Tick the assistant under
*Optional* in Choose what to install to get the console's chat assistant.
The last step downloads its model (2.7 GB, from Hugging Face; the Assistant
line's help gives the model's licence), so this needs internet. If the
download fails, the assistant stays off and Setup still finishes. To add it
later: Maintenance › Optional parts, tick Assistant, then Apply.

**Internet lookups (optional, off).** The assistant can look up public
security references (level 1) and search the web through your own SearXNG
(level 2). Turn them on in the console under Administer, Assistant; each
switch shows what leaves your network. See the
[admin guide](components/openvibes-admin.md#assistant-internet-lookups-risk-levels).

The last screen shows, once:

- the console address and the `admin` password: **write the password down**;
- where the root key was written (move it offline, then delete it there);
- what to do next: sign in, change the password, then add hosts from the
  console (Enrollment).

Details: [`openvibes-admin.md`](components/openvibes-admin.md) (the Install
screens) and [`appliance-iso.md`](components/appliance-iso.md).

## 4. Add a second host

In the console (step 5 has how to sign in), open **Enrollment**. Under
**Add a host**:

- **Copy CLI install** copies a one-line command: paste it into a root
  shell on the second host;
- **Install package** downloads a script that does the same: copy it to the
  host and run `sudo sh openvibes-agent-install.sh`.

The command looks like:

```sh
curl -fsSL https://openvibes-project.github.io/install.sh | sudo sh -s -- \
  --agent --platform HOST --token TOKEN --ca-sha256 FINGERPRINT \
  --rules … --alarm-rules …
```

The script fetches the platform's CA, refuses it unless its SHA-256
fingerprint matches, installs `openvibes-agent`, enrolls and prints
`enrolled as agent.…`. Both carry the platform's standing token, which
never expires and enrolls any number of hosts: keep them private, and
revoke the token under Enrollment if one leaks.

## 5. See it in the console

Open `https://HOSTNAME` and sign in as `admin`. The browser warns about the
certificate: it is issued by your platform's own CA. To stop the warning,
give the console a certificate your browsers already trust: in the admin
screens (step 3), Maintenance › Certificates › Console certificate
(paste or pick it and its key, or a .p12). Agents keep the platform's.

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
- Check, repair, update, change components or uninstall: Maintenance
  (Update, Repair, Optional parts, Uninstall).
- Services and configuration: the Services and Configuration tabs. Install
  added you to `openvibes-operators`; log in again before using them.
- Hosts without network access: the agent writes an export file; loading it
  into the platform has no screen yet
  ([#495](https://github.com/openvibes-project/openvibes-platform/issues/495)).
