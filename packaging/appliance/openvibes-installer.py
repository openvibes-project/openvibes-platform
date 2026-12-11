#!/usr/bin/python3 -I
"""The OpenVIBES appliance installer's screens (#549, #742).

Runs in the kickstart's %pre, on a console of AlmaLinux's installer, before
anything is written: keyboard, disk, administrator, network, confirm. The look
is openvibes_look.py, the network's rules openvibes_network.py. Writes the
kickstart lines for them to OUT (%include'd by openvibes-appliance.ks);
Anaconda then installs unattended. Nothing is erased until the confirm screen
has been answered with "erase <disk>".

Usage: openvibes-installer.py [--console N] 3>OUT    (--self-test: check the rules)
The kickstart lines go to file descriptor 3, which the caller opens on OUT.
--console N runs on /dev/ttyN as its own session and shows that console (in
%pre there is no terminal; console 6 is Anaconda's, so the kickstart uses 8).
"""

import curses
import fcntl
import json
import locale
import os
import re
import subprocess
import sys
import tempfile
import termios

# Only the disk's own files: -I leaves the script's folder out.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import openvibes_look  # noqa: E402
import openvibes_network  # noqa: E402
from openvibes_look import ARROWS, ENTER, ESC, Look, edited, moved, tail  # noqa: E402
from openvibes_network import Network, Settings, devices  # noqa: E402

MIN_DISK = 30 * 1024**3  # 30 GB, as lsblk and the screen count it (GiB)
MIN_PASSWORD = 12
STEPS = ["Keyboard", "Disk", "Administrator", "Network", "Confirm"]
NAME = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
TAKEN = {"root", "postgres", "admin", "lab"}  # admin: the console's own account


def gb(size):
    return f"{size / 1024**3:.0f} GB"


def name_problem(name):
    if not NAME.match(name):
        return "Use lowercase letters, digits, - and _ (start with a letter), at most 32."
    if name in TAKEN or name.startswith("openvibes"):
        return f"{name} is used by the system. Choose another name."
    return None


def password_problem(password, again):
    if len(password) < MIN_PASSWORD:
        return f"At least {MIN_PASSWORD} characters."
    if password != again:
        return "The passwords do not match."
    return None


def medium():
    """The disk this installer boots from (a USB stick), or None."""
    src = subprocess.run(["findmnt", "-no", "SOURCE", "/run/install/repo"],
                         capture_output=True, text=True).stdout.strip()
    if not src:
        return None
    parent = subprocess.run(["lsblk", "-no", "PKNAME", src], capture_output=True, text=True).stdout.split()
    return parent[0] if parent else os.path.basename(src)


def disks():
    """The disks to offer: (name, size, model, too_small). The installer's
    own medium is left out."""
    out = subprocess.run(["lsblk", "-J", "-b", "-d", "-o", "NAME,TYPE,SIZE,MODEL,RO"],
                         capture_output=True, text=True, check=True).stdout
    boot = medium()
    found = []
    for dev in json.loads(out)["blockdevices"]:
        if dev["type"] != "disk" or dev.get("ro") or dev["name"] == boot:
            continue
        if dev["name"].startswith(("zram", "loop")):
            continue
        size = int(dev["size"])
        found.append((dev["name"], size, (dev.get("model") or "").strip(), size < MIN_DISK))
    return found


# The common layouts, named, at the top of the list; every other keymap below.
COMMON = [("us", "English (US)"), ("gb", "English (UK)"), ("se", "Swedish"),
          ("no", "Norwegian"), ("dk", "Danish"), ("fi", "Finnish"), ("is", "Icelandic"),
          ("de", "German"), ("ch", "Swiss"), ("fr", "French"), ("be", "Belgian"),
          ("nl", "Dutch"), ("es", "Spanish"), ("pt", "Portuguese"), ("it", "Italian"),
          ("pl", "Polish"), ("cz", "Czech"), ("hu", "Hungarian"), ("ru", "Russian"),
          ("ua", "Ukrainian"), ("tr", "Turkish"), ("jp", "Japanese"), ("br", "Brazilian"),
          ("ca", "Canadian")]


MARKER = "openvibes-appliance"  # on /boot, written by the kickstart's %post


def installed(boot):
    """(disk, date) for every disk that holds an installed appliance: its
    /boot carries MARKER. Each plain file system is mounted read-only for a
    look; any that will not mount is skipped."""
    out = subprocess.run(["lsblk", "-J", "-o", "NAME,FSTYPE,PKNAME,TYPE"],
                         capture_output=True, text=True).stdout
    found, where = [], tempfile.mkdtemp(prefix="openvibes-look-")

    def walk(devs):
        for dev in devs:
            yield dev
            yield from walk(dev.get("children", []))

    for dev in walk(json.loads(out or '{"blockdevices": []}')["blockdevices"]):
        if dev.get("type") != "part" or dev.get("fstype") not in ("xfs", "ext4") or dev.get("pkname") == boot:
            continue
        opts = "ro,norecovery" if dev["fstype"] == "xfs" else "ro"
        if subprocess.run(["mount", "-o", opts, f"/dev/{dev['name']}", where], capture_output=True).returncode:
            continue
        try:
            with open(os.path.join(where, MARKER), encoding="utf-8") as f:
                found.append((dev["pkname"], f.read().strip()))
        except OSError:
            pass
        finally:
            subprocess.run(["umount", where], capture_output=True)
    os.rmdir(where)
    return found


# The short list's last row: opens every keymap (#560).
OTHER = ("", "Other layout…")


def keymaps():
    """(named, every): the common layouts as (keymap, label), and every
    keymap: those first, then the rest by their own name."""
    found = subprocess.run(["localectl", "list-keymaps", "--no-pager"],
                           capture_output=True, text=True).stdout.split()
    names = dict(COMMON)
    named = [(m, f"{names[m]:<16}{m}") for m, _ in COMMON if m in found or not found]
    return named, named + [(m, m) for m in found if m not in names]


def kickstart(keymap, disk, name, password_hash, network):
    """The network lines come last: they may end in a %post."""
    return "\n".join([
        f"keyboard --vckeymap={keymap}",
        f"ignoredisk --only-use={disk}",
        "zerombr",
        f"clearpart --all --initlabel --drives={disk}",
        "autopart --type=lvm",
        f"bootloader --boot-drive={disk}",
        f"user --name={name} --groups=wheel --iscrypted --password='{password_hash}'",
        *network,
        "",
    ])


def crypt(password):
    return subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=password,
                          capture_output=True, text=True, check=True).stdout.strip()


def shown_layouts(rows, every, typed):
    """rows with no filter; with one, every keymap whose label matches."""
    if not typed:
        return rows
    return [(m, label) for m, label in every if typed.lower() in label.lower()]


def nearest(usable, pick, k):
    """The usable row next to pick in the direction of an arrow key k."""
    step = ARROWS.get(k)
    later = [i for i in usable if step and (i - pick) * step > 0]
    return min(later, key=lambda i: abs(i - pick)) if later else pick


class Screens:
    """One method a screen; each returns its answer, or None on Esc."""

    def __init__(self, look):
        self.look = look

    def step(self, at, header, keys, **frame):
        self.look.frame(f"Install › {STEPS[at]}", keys, **frame)
        self.look.steps(STEPS, at)
        self.look.header(header)

    def already(self, found):
        """True: install again. Restarts the machine otherwise."""
        rows = [("Restart", "starts OpenVIBES"), ("Install again", "erases it and starts over")]
        helps = ["If you have just installed it, remove the USB stick first.", ""]
        at = 0
        while True:
            self.look.frame("Install", [("Enter", "Choose")], back=None)
            self.look.header("OpenVIBES is already installed here", 8)
            for i, (disk, date) in enumerate(found[:3]):
                self.look.put(10 + i, [("", f"{disk:<22} "), ("d", f"installed {date}")])
            self.look.rows(rows, at, 0, y=15)
            self.look.help(helps[at])
            k = self.look.key()
            at = moved(at, k, len(rows))
            if k in ENTER and at == 1:
                return True
            if k in ENTER:
                subprocess.run(["systemctl", "reboot"])
                return False

    def keyboard(self, named, every, current):
        """The named layouts and Other layout…, which opens every keymap;
        a filter always searches every keymap. None: Esc on the short list."""
        full = current not in [m for m, _ in named]
        while True:
            chosen = self.layouts(every if full else named + [OTHER], every, current, full)
            if chosen == OTHER[0]:
                full = True
            elif chosen is None and full:
                full = False
            else:
                return chosen

    def layouts(self, rows, every, current, full):
        """One list: the chosen keymap, OTHER's, or None on Esc."""
        typed, top = "", 0
        keys = [m for m, _ in rows]
        pick = keys.index(current) if current in keys else 0
        while True:
            shown = shown_layouts(rows, every, typed)
            pick = max(0, min(pick, len(shown) - 1))
            self.step(0, "Keyboard layout: every layout" if full else "Keyboard layout", [("Enter", "Next")],
                      back="Back" if full else "Power off")
            self.look.put(11, [("", f"{'Type to filter':<22} "), ("b", tail(typed, 40))])
            top = self.look.rows([(label, "") for _, label in shown], pick, top, y=13, shown=6, gap=1)
            self.look.help("It applies now, so the password is typed in it.",
                           None if shown else "No layout matches. Backspace changes the filter.")
            k = self.look.key()
            if k in ENTER and shown:
                return shown[pick][0]
            if k == ESC:
                return None
            if k in ARROWS:
                pick = moved(pick, k, len(shown))
            elif (new := edited(typed, k)) is not None:
                typed, pick = new, 0

    def disk(self, found, pick):
        usable, top = [i for i, d in enumerate(found) if not d[3]], 0
        rows = [(name, " · ".join(part for part in (gb(size), model, small and "too small: 30 GB or more") if part))
                for name, size, model, small in found]
        while True:
            self.step(1, "Disk to install on", [("Enter", "Next")])
            top = self.look.rows(rows, pick if pick in usable else -1, top)
            self.look.help("Everything on it is erased, after you confirm.",
                           None if usable else "No disk of 30 GB or more was found.")
            k = self.look.key()
            if k == ESC:
                return None
            if k in ENTER and pick in usable:
                return pick
            pick = nearest(usable, pick, k)

    def admin(self, name):
        values, at, problem = [name, "", ""], 0, None
        helps = ["Signs in on this console and over SSH. root stays locked.",
                 f"At least {MIN_PASSWORD} characters.", "The same password again.", ""]
        while True:
            shown = [values[0], "•" * len(values[1]), "•" * len(values[2])]
            rows = [(label, tail(text, 44) if i == at else text[-44:])
                    for i, (label, text) in enumerate(zip(["Name", "Password", "Password again"], shown))]
            self.step(2, "Administrator", [("Enter", "Next")])
            self.look.rows(rows + [("Next", "to Network")], at, 0)
            self.look.help(helps[at], problem)
            k = self.look.key()
            if k == ESC:
                return None
            if k in ARROWS or k == "\t":
                at = (at + ARROWS.get(k, 1)) % 4
            elif k in ENTER and at < 3:
                at += 1
            elif k in ENTER:
                problem = name_problem(values[0]) or password_problem(values[1], values[2])
                if not problem:
                    return values[0], values[1]
                at = 0 if name_problem(values[0]) else 1
                if at:
                    values[1] = values[2] = ""
            elif at < 3 and (new := edited(values[at], k)) is not None:
                values[at], problem = new, None

    def confirm(self, disk, rows):
        typed, want = "", f"erase {disk[0]}"
        what = " · ".join(part for part in (disk[0], gb(disk[1]), disk[2]) if part)
        while True:
            self.step(4, "Ready to install", [("Enter", "Install")], move=False)
            self.look.put(12, [("", f"{'Disk':<22} "), ("d", what[:34] + " · "), ("r", "erased")])
            for i, (name, value) in enumerate(rows):
                self.look.row(13 + i, name, value, False)
            self.look.put(14 + len(rows), [("", "Type "), ("b", want), ("", " to start:  "), ("b", tail(typed, 30))])
            self.look.help("The machine restarts when it is done: remove the USB stick then.")
            k = self.look.key()
            if k == ESC:
                return False
            if k in ENTER and typed == want:
                return True
            if (new := edited(typed, k)) is not None:
                typed = new


class Flow:
    """The screens in order; Esc goes one back. Each step returns the next
    one, or None when the answers are complete."""

    def __init__(self, look):
        self.s = Screens(look)
        (self.named, self.every), self.found = keymaps(), disks()
        self.keymap, self.name, self.password = "us", "", ""
        self.pick = next((i for i, d in enumerate(self.found) if not d[3]), 0)
        self.net = Settings(devices())
        self.net.ask()  # answered by the time the Network step opens
        self.network = Network(self.s, self.net)

    def keyboard_step(self):
        chosen = self.s.keyboard(self.named, self.every, self.keymap)
        if chosen is None:
            subprocess.run(["systemctl", "poweroff"])
            raise SystemExit(1)
        self.keymap = chosen
        subprocess.run(["loadkeys", chosen], capture_output=True)
        return 1

    def disk_step(self):
        chosen = self.s.disk(self.found, self.pick)
        if chosen is None:
            return 0
        self.pick = chosen
        return 2

    def admin_step(self):
        got = self.s.admin(self.name)
        if got is None:
            return 1
        self.name, self.password = got
        return 3

    def network_step(self):
        return 4 if self.network.run() else 2

    def confirm_step(self):
        rows = [("Administrator", self.name)] + self.network.summary()
        return None if self.s.confirm(self.found[self.pick], rows) else 3

    def run(self):
        steps = [self.keyboard_step, self.disk_step, self.admin_step, self.network_step, self.confirm_step]
        step = 0
        while step is not None:
            step = steps[step]()
        self.net.stop()
        return kickstart(self.keymap, self.found[self.pick][0], self.name, crypt(self.password),
                         self.net.kickstart())


def run(win):
    curses.set_escdelay(25)  # Esc answers at once, not after 1 s
    look = Look(win)
    there = installed(medium())
    if there and not Screens(look).already(there):
        return None
    return Flow(look).run()


def self_test():
    assert name_problem("lime") is None
    assert name_problem("Lime") and name_problem("1x") and name_problem("root")
    assert name_problem("openvibes-ingest") and name_problem("a" * 33)
    assert password_problem("short", "short")
    assert password_problem("a" * 12, "b" * 12)
    assert password_problem("a" * 12, "a" * 12) is None
    named = [("us", "English (US)    us"), ("ca", "Canadian        ca")]
    every = named + [("cf", "cf"), ("dvorak", "dvorak")]
    assert shown_layouts(named + [OTHER], every, "") == named + [OTHER]
    assert shown_layouts(named + [OTHER], every, "dvo") == [("dvorak", "dvorak")]
    assert shown_layouts(named + [OTHER], every, "ca") == [("ca", "Canadian        ca")]
    ks = kickstart("se", "vda", "lime", "$6$salt$hash", ["network --bootproto=dhcp"])
    assert "keyboard --vckeymap=se\n" in ks and "--drives=vda\n" in ks
    assert "user --name=lime --groups=wheel --iscrypted --password='$6$salt$hash'\nnetwork --bootproto=dhcp\n" in ks
    openvibes_look.self_test()
    openvibes_network.self_test()
    print("ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        sys.exit(0)
    args = sys.argv[1:]
    if args[:1] == ["--console"] and len(args) == 2:
        tty = f"/dev/tty{int(args[1])}"
        os.setsid()
        fd = os.open(tty, os.O_RDWR)
        fcntl.ioctl(fd, termios.TIOCSCTTY, 1)
        for std in (0, 1, 2):
            os.dup2(fd, std)
        subprocess.run(["chvt", args[1]], check=True)
        args = args[2:]
    if args:
        sys.exit(__doc__)
    try:
        out = os.fdopen(3, "w", encoding="utf-8")
    except OSError:
        sys.exit("file descriptor 3 must be open for the kickstart lines (3>FILE)")
    os.environ.setdefault("TERM", "linux")
    locale.setlocale(locale.LC_ALL, "")  # curses draws ·, ↑↓ and • only in a UTF-8 locale
    lines = curses.wrapper(run)
    if lines is None:
        sys.exit(1)
    with out:
        out.write(lines)
