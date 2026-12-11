"""The appliance installer's network step (#742): the wired devices, what
DHCP hands them, the rules for what is typed, and the kickstart lines. The
rules and words are the admin TUI's (crates/platform-host/src/network.rs and
timesync.rs): what is set here shows up in Appliance settings as set there.
IPv4 only, as there."""

import ipaddress
import re
import subprocess
import threading

from openvibes_look import ARROWS, ENTER, ESC, edited, moved, tail

PROBE = "openvibes-probe-"
WAIT = 20  # seconds a device gets to be handed an address
MAX_DNS, MAX_NTP = 3, 4
LABEL = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)")


def terse(line):
    """The fields of an `nmcli -t` line (`\\:` is a colon in a value)."""
    return [re.sub(r"\\(.)", r"\1", f) for f in re.split(r"(?<!\\):", line)]


def nmcli(*args):
    """(worked, output). An installer without NetworkManager has no devices."""
    try:
        out = subprocess.run(["nmcli", "--colors", "no", *args], capture_output=True, text=True)
    except OSError:
        return False, ""
    return out.returncode == 0, out.stdout


class Device:
    """A wired device, and what DHCP handed it (empty until it answers)."""

    def __init__(self, name, mac="", link=True):
        self.name, self.mac, self.link = name, mac, link
        self.asking = False
        self.address = self.gateway = ""
        self.dns, self.ntp = [], []

    def read(self, text):
        """Fills in from `nmcli -t -f IP4,DHCP4 device show`."""
        dns, address = [], ""
        for line in text.splitlines():
            key, _, value = line.partition(":")
            value = re.sub(r"\\(.)", r"\1", value).strip()
            key = key.split("[")[0]
            if key == "IP4.ADDRESS" and not address:
                address = value
            elif key == "IP4.GATEWAY":
                self.gateway = value
            elif key == "IP4.DNS":
                dns.append(value)
            elif key == "DHCP4.OPTION" and value.startswith("ntp_servers = "):
                self.ntp = value.partition(" = ")[2].split()[:MAX_NTP]
        self.dns = dns[:MAX_DNS]
        self.address = address  # last: the screen takes it as the answer

    def ask(self):
        """Asks DHCP, over a connection that is gone again afterwards:
        Anaconda makes its own from the kickstart."""
        probe = PROBE + self.name
        try:
            nmcli("connection", "add", "save", "no", "type", "ethernet", "ifname", self.name,
                  "con-name", probe, "autoconnect", "no", "ipv6.method", "disabled")
            if nmcli("--wait", str(WAIT), "connection", "up", probe)[0]:
                self.read(nmcli("-t", "-f", "IP4,DHCP4", "device", "show", self.name)[1])
        finally:
            nmcli("connection", "delete", probe)
            self.asking = False


def devices():
    found = []
    for line in nmcli("-t", "-f", "DEVICE,TYPE,STATE", "device")[1].splitlines():
        name, kind, state = (terse(line) + ["", "", ""])[:3]
        if kind == "ethernet":
            mac = nmcli("-g", "GENERAL.HWADDR", "device", "show", name)[1].strip().replace("\\", "")
            found.append(Device(name, mac.lower(), state != "unavailable"))
    return found


def host_address(text):
    """The address, when a host can have it."""
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    bad = ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local
    return None if bad or str(ip) == "255.255.255.255" else ip


def interface(text):
    """ADDRESS/PREFIX (1 to 30) of a host, or None."""
    address, slash, prefix = text.partition("/")
    if not slash or not re.fullmatch(r"[0-9]{1,2}", prefix) or not 1 <= int(prefix) <= 30:
        return None
    if host_address(address) is None:
        return None
    net = ipaddress.IPv4Interface(f"{address}/{int(prefix)}")
    ends = (net.network.network_address, net.network.broadcast_address)
    return None if net.ip in ends else net


def host_or_address(text):
    return len(text) <= 253 and all(LABEL.fullmatch(part) for part in text.split("."))


def split(text):
    return [part.strip() for part in text.split(",") if part.strip()]


def address_problem(text):
    return None if interface(text) else "ADDRESS/PREFIX, for example 192.168.1.50/24."


def gateway_problem(text, address):
    ip, net = host_address(text), interface(address)
    if ip is None:
        return "Not an address, for example 192.168.1.1."
    if net and ip not in net.network:
        return f"{ip} is not in {net.network}, the address's network."
    if net and ip == net.ip:
        return f"{ip} is this appliance's own address."
    return None


def dns_problem(text):
    servers = split(text)
    if not servers:
        return "At least one DNS server."
    if len(servers) > MAX_DNS:
        return f"At most {MAX_DNS} servers."
    bad = [s for s in servers if host_address(s) is None]
    return f"{bad[0]} is not an address." if bad else None


def ntp_problem(text):
    servers = split(text)
    if len(servers) > MAX_NTP:
        return f"At most {MAX_NTP} servers."
    for i, server in enumerate(servers):
        if not host_or_address(server):
            return f"{server} is not a host name or an address."
        if server.lower() in (s.lower() for s in servers[:i]):
            return f"{server} is listed twice."
    return None


# The same files Appliance settings › Time writes (setup/time.rs): a drop-in,
# and the distribution's own sources commented out so it can put them back.
CHRONY = r"""%post --erroronfail
set -e
install -d -m 0755 /etc/chrony.d
cat > /etc/chrony.d/50-openvibes.conf <<'EOF'
# Written by OpenVIBES (System > Time). Do not edit.
@SERVERS@
EOF
sed -i -E 's,^[[:space:]]*((pool|server)[[:space:]]|sourcedir[[:space:]]+/run/chrony-dhcp([[:space:]]|$)),#openvibes# &,' /etc/chrony.conf
grep -Eq '^[[:space:]]*(confdir|include)[[:space:]].*/etc/chrony\.d' /etc/chrony.conf ||
    printf '\nconfdir /etc/chrony.d\n' >> /etc/chrony.conf
%end"""


class Settings:
    """The answers of the Network step."""

    def __init__(self, found):
        self.devices = found
        linked = [i for i, d in enumerate(found) if d.link]
        self.at = linked[0] if linked else 0
        self.picked = False  # by hand
        self.fixed, self.dns_auto = False, True
        self.address = self.gateway = self.dns = self.ntp = ""

    @property
    def device(self):
        return self.devices[self.at] if self.devices else Device("", link=False)

    def ask(self):
        """Asks DHCP on every device that has a cable and no answer yet, in
        the background."""
        for device in self.devices:
            if device.link and not device.address and not device.asking:
                device.asking = True
                threading.Thread(target=device.ask, daemon=True).start()

    def stop(self):
        """Nothing of the asking is left for Anaconda to find."""
        for device in self.devices:
            if device.asking:
                nmcli("connection", "delete", PROBE + device.name)

    def look(self):
        """Reads the cables again: one may have been plugged in since."""
        had = self.device.link
        links = {d.name: d.link for d in devices()}
        for device in self.devices:
            device.link = links.get(device.name, device.link)
            if not device.link:  # another network may be at its next cable
                device.address = device.gateway = ""
                device.dns, device.ntp = [], []
        if not had and not self.device.link:
            self.at = next((i for i, d in enumerate(self.devices) if d.link), self.at)

    def prefer(self):
        """The device DHCP answered on, until one is picked by hand."""
        if not self.picked and not self.fixed and not self.device.address:
            self.at = next((i for i, d in enumerate(self.devices) if d.address), self.at)

    def choose_fixed(self):
        """The fields start from what DHCP gave."""
        self.fixed = True
        self.address = self.address or self.device.address
        self.gateway = self.gateway or self.device.gateway
        self.ntp = self.ntp or ", ".join(self.device.ntp)
        if not self.device.dns:
            self.dns_auto = False

    def choose_dhcp(self):
        """What choose_fixed filled in goes; what was typed stays."""
        self.fixed = False
        self.dns_auto = self.dns_auto or not self.dns
        if split(self.ntp) == self.device.ntp:
            self.ntp = ""

    def next_device(self):
        """The next device; what came from the last one's network goes."""
        self.at, self.picked = (self.at + 1) % len(self.devices), True
        self.address = self.gateway = self.dns = self.ntp = ""
        self.dns_auto = True
        if self.fixed:
            self.choose_fixed()

    def own_dns(self):
        """Unticks or ticks DNS from DHCP."""
        self.dns_auto = not self.dns_auto
        if not self.dns_auto:
            self.dns = self.dns or ", ".join(self.device.dns)

    def rows(self):
        rows = ["device"] if len(self.devices) > 1 else []
        rows += ["dhcp", "static"]
        if self.fixed:
            rows += ["address", "gateway"]
        rows.append("dns_auto")
        if not self.dns_auto:
            rows.append("dns")
        return rows + ["ntp", "next"]

    def problem(self, row, text=None):
        """What is wrong with a row's value (or with `text`, being typed)."""
        if row == "dns_auto" and self.fixed and self.dns_auto and not self.device.dns:
            return "DHCP gave no DNS server: untick this and type your own."
        check = {"address": address_problem, "gateway": lambda t: gateway_problem(t, self.address),
                 "dns": dns_problem, "ntp": ntp_problem}.get(row)
        return check((getattr(self, row) if text is None else text).strip()) if check else None

    def first_problem(self):
        """The first row that is wrong, or None."""
        return next((row for row in self.rows() if self.problem(row)), None)

    def servers(self):
        """The DNS servers to write; none means DHCP's, asked each time."""
        if not self.dns_auto:
            return split(self.dns)
        return self.device.dns if self.fixed else []

    def kickstart(self):
        """The network line, and chosen time servers as a %post. Every value
        was checked."""
        line = ["network"]
        if self.fixed:
            net = interface(self.address)
            line += ["--bootproto=static", f"--ip={net.ip}", f"--netmask={net.netmask}",
                     f"--gateway={host_address(self.gateway)}"]
        else:
            line.append("--bootproto=dhcp")
        servers = [str(host_address(s)) for s in self.servers()]
        if servers:
            line.append("--nameserver=" + ",".join(servers))
            if not self.fixed:
                line.append("--ipv4-ignore-auto-dns")
        if self.device.name:
            line.append(f"--device={self.device.name}")
        lines = [" ".join(line + ["--activate", "--onboot=yes"])]
        if ntp := split(self.ntp):
            lines.append(CHRONY.replace("@SERVERS@", "\n".join(f"server {s} iburst" for s in ntp)))
        return lines


class Network:
    """The Network step (instnet.py): DHCP or a fixed address, the DNS and
    the time servers, each checked as it is typed."""

    FIELDS = {"address": "Address", "gateway": "Gateway", "dns": "DNS servers", "ntp": "Time servers"}
    HELP = {
        "device": "The network port this appliance uses.",
        "dhcp": "The address your network's DHCP server hands out. Most networks.",
        "static": "You type it. The fields start from what DHCP gave.",
        "address": "The address and its network size, as 192.168.1.50/24.",
        "gateway": "Your router's address, on the same network.",
        "dns_auto": "The name servers your network hands out.",
        "dns": "One to three addresses, with commas between them.",
        "ntp": "Names or addresses, with commas between them. Empty is automatic.",
        "next": "",
    }

    def __init__(self, screens, net):
        self.screens, self.net = screens, net
        self.row, self.top, self.typing = "dhcp", 0, None

    def dhcp(self):
        """What DHCP says on this device."""
        device = self.net.device
        if device.address:
            return f"{device.address} from your network"
        if device.asking:
            return "asking your network…"
        if not device.name:
            return "no wired network port found"
        return ("no answer" if device.link else "no cable") + " · Space asks again"

    def time(self):
        net = self.net
        if net.ntp:
            return net.ntp
        if net.fixed:
            return "AlmaLinux's pool"
        return f"{', '.join(net.device.ntp)} from DHCP" if net.device.ntp else "from DHCP, else AlmaLinux's pool"

    def shown(self, row):
        """(name, value) of a row."""
        net = self.net
        if row in self.FIELDS:
            value = self.time() if row == "ntp" else getattr(net, row) or "not set"
            if row == self.row and self.typing is not None:
                value = tail(self.typing, 44)
            return self.FIELDS[row], value[-45:]
        return {
            "device": ("Network port", f"{net.device.name} · {'cable in' if net.device.link else 'no cable'}"),
            "dhcp": ("( ) DHCP" if net.fixed else "(●) DHCP", self.dhcp()),
            "static": ("(●) Fixed address" if net.fixed else "( ) Fixed address", "you type it"),
            "dns_auto": (f"[{'x' if net.dns_auto else ' '}] DNS from DHCP",
                         ", ".join(net.device.dns) or "none yet" if net.dns_auto else "using your own servers"),
            "next": ("Next", "to Confirm"),
        }[row]

    def draw(self, rows):
        if self.typing is not None:
            keys = [("Enter", "Keep")]
        elif self.row in ("dhcp", "static"):
            keys = [("Space", "Choose"), ("Enter", "Confirm")]
        elif self.row == "dns_auto":
            keys = [("Space", "Select/deselect"), ("Enter", "Confirm")]
        else:
            keys = {"device": [("Space", "Next port")], "next": [("Enter", "Next")]}.get(self.row, [("Enter", "Change")])
        device, look = self.net.device, self.screens.look
        name = f"Network: {device.name} · {device.mac}" if device.name else "Network"
        self.screens.step(3, name, keys, move=self.typing is None)
        self.top = look.rows([self.shown(row) for row in rows], rows.index(self.row), self.top)
        look.help(self.HELP[self.row], self.net.problem(self.row, self.typing))

    def typed(self, k):
        """A key while a value is typed: Enter keeps it, Esc forgets it."""
        if k in ENTER:
            parts = split(self.typing) if self.row in ("dns", "ntp") else [self.typing.strip()]
            setattr(self.net, self.row, ", ".join(parts))
            self.typing = None
        elif k == ESC:
            self.typing = None
        elif (new := edited(self.typing, k)) is not None:
            self.typing = new

    def choose(self, k):
        """Space or Enter on a row. True: the step is done."""
        net, row, enter = self.net, self.row, k in ENTER
        if row in self.FIELDS and enter:
            self.typing = getattr(net, row)
        elif row == "device" and not enter:
            net.next_device()
        elif row == "static":
            net.choose_fixed()
            self.row = "address"
        elif row == "dns_auto" and not enter:
            net.own_dns()
        elif row in ("device", "dns_auto"):
            rows = net.rows()
            self.row = rows[rows.index(row) + 1]
        elif row == "dhcp":
            net.choose_dhcp()
            if not enter:
                net.look()
                net.ask()
        if enter and row in ("dhcp", "next"):
            self.row = net.first_problem() or "next"
            return self.row == "next"
        return False

    def run(self):
        """True: go on; None: Esc."""
        net = self.net
        net.look()
        net.ask()
        while True:
            net.prefer()
            rows, asking = net.rows(), net.device.asking
            self.draw(rows)
            k = self.screens.look.key(wait=any(d.asking for d in net.devices))
            if asking and not net.device.asking and net.fixed and self.typing is None:
                net.choose_fixed()  # the answer came after Fixed was chosen
            if k is None:
                continue
            if self.typing is not None:
                self.typed(k)
            elif k == ESC:
                return None
            elif k in ARROWS:
                self.row = rows[moved(rows.index(self.row), k, len(rows))]
            elif (k == " " or k in ENTER) and self.choose(k):
                return True

    def summary(self):
        """Confirm's rows."""
        net = self.net
        if net.fixed:
            how = f"fixed {net.address} · gateway {net.gateway}"
        else:
            how = "DHCP" + (f" · {net.device.address} now" if net.device.address else "")
        port = [("Network port", net.device.name)] if len(net.devices) > 1 else []
        return port + [("Network", how), ("DNS servers", ", ".join(net.servers()) or "from DHCP"),
                ("Time servers", self.time()[:54])]


def self_test():
    assert terse(r"a\:b:ethernet:up") == ["a:b", "ethernet", "up"]
    for good in ("192.168.1.50/24", "10.0.0.5/8", "10.0.0.1/30"):
        assert address_problem(good) is None, good
    for bad in ("", "192.168.1.50", "192.168.1.50/", "192.168.1.50/31", "192.168.1.50/0", "192.168.1.0/24",
                "192.168.1.255/24", "127.0.0.1/8", "1.2.3/24", "192.168.1.50/255.255.255.0", "::1/24"):
        assert address_problem(bad), bad
    assert gateway_problem("192.168.1.1", "192.168.1.50/24") is None
    assert "not in 192.168.1.0/24" in gateway_problem("10.0.0.1", "192.168.1.50/24")
    assert gateway_problem("192.168.1.50", "192.168.1.50/24") and gateway_problem("x", "192.168.1.50/24")
    assert dns_problem("192.168.1.1, 9.9.9.9") is None
    assert dns_problem("") and dns_problem("a.b") and dns_problem("1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4")
    assert ntp_problem("") is None and ntp_problem("ntp.lime.lab, 10.0.0.1") is None
    for bad in ("a b", "x;y", "a,A", "a,b,c,d,e", "a\nb", "-a", "a."):
        assert ntp_problem(bad), bad

    device = Device("enp1s0", "52:54:00:3a:1f:07")
    device.read("IP4.ADDRESS[1]:192.168.1.73/24\nIP4.GATEWAY:192.168.1.1\nIP4.ROUTE[1]:dst = 0.0.0.0/0\n"
                "IP4.DNS[1]:192.168.1.1\nDHCP4.OPTION[4]:ntp_servers = 10.0.0.1 10.0.0.2\n"
                "DHCP4.OPTION[9]:requested_ntp_servers = 1\n")
    assert (device.address, device.gateway) == ("192.168.1.73/24", "192.168.1.1")
    assert (device.dns, device.ntp) == (["192.168.1.1"], ["10.0.0.1", "10.0.0.2"])

    s = Settings([device])
    assert s.rows() == ["dhcp", "static", "dns_auto", "ntp", "next"] and s.first_problem() is None
    assert s.kickstart() == ["network --bootproto=dhcp --device=enp1s0 --activate --onboot=yes"]
    s.own_dns()
    assert s.dns == "192.168.1.1"
    s.dns = "1.1.1.1, 9.9.9.9"
    assert "--nameserver=1.1.1.1,9.9.9.9 --ipv4-ignore-auto-dns" in s.kickstart()[0]

    s = Settings([device])
    s.choose_fixed()
    assert (s.address, s.gateway, s.ntp) == ("192.168.1.73/24", "192.168.1.1", "10.0.0.1, 10.0.0.2")
    line, post = s.kickstart()
    assert line == ("network --bootproto=static --ip=192.168.1.73 --netmask=255.255.255.0 "
                    "--gateway=192.168.1.1 --nameserver=192.168.1.1 --device=enp1s0 --activate --onboot=yes")
    assert "\nserver 10.0.0.1 iburst\nserver 10.0.0.2 iburst\nEOF\n" in post and post.endswith("\n%end")
    s.gateway = "10.0.0.1"
    assert s.first_problem() == "gateway"
    s.choose_dhcp()
    assert s.first_problem() is None and s.ntp == ""

    # No cable or no DHCP answer: DHCP still goes on, and a fixed address
    # does once it is typed whole.
    s = Settings([])
    assert s.first_problem() is None and s.kickstart() == ["network --bootproto=dhcp --activate --onboot=yes"]
    s.choose_fixed()
    assert s.first_problem() == "address" and "dns" in s.rows()
    s.choose_dhcp()
    assert s.first_problem() is None and s.dns_auto

    s = Settings([Device("silent"), device])
    assert s.device.name == "silent"
    s.prefer()
    assert s.device is device
    s.next_device()
    s.prefer()
    assert s.device.name == "silent"
    s = Settings([Device("a", link=False), device])
    assert s.device is device and s.rows()[0] == "device"
    s.choose_fixed()
    s.next_device()
    assert s.device.name == "a" and s.address == "" and not s.dns_auto
