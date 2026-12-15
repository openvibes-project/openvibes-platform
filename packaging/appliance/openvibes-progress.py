#!/usr/bin/python3 -I
"""The appliance installer's progress screen after `erase` (#790).

Started in the background by the kickstart's %pre once the screens are
answered; keeps console 8 on OpenVIBES' look until the machine restarts.
Follows Anaconda's own log: its "Queue started" lines for the steps and
its "Installing NAME.ARCH (N/M)" lines for the packages. A failure (a
crash file, or an error on Anaconda's screen) turns the step red; Enter
then shows Anaconda's screen (console 1) with the whole error.

Usage: openvibes-progress.py --console N    (--self-test: check the reading)
"""

import curses
import glob
import locale
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import openvibes_look  # noqa: E402
from openvibes_look import ENTER, W, Look  # noqa: E402

LOG = "/tmp/anaconda.log"
CHOICE = "/tmp/openvibes-choice.ks"
ASKED = ["Keyboard", "Disk", "Administrator", "Network", "Confirm"]
# A step and the queue that starts it, in the order Anaconda runs them.
STEPS = [("Disk", None), ("Packages", "Payload installation"), ("Bootloader", "Bootloader installation"),
         ("Settings", "Configuration queue"), ("Restart", None)]
DONE = "Installation successfully finished"
PACKAGE = re.compile(r"Installing (\S+)\.\w+ \((\d+)/(\d+)\)")
ERROR = re.compile(r"\berror\b", re.IGNORECASE)
SPIN = ["█░░░", "▓█░░", "▒▓█░", "░▒▓█", "░░█▓", "░█▓▒", "█▓▒░"]  # the TUI's console spinner
MARK = "░▒▓█"


def reading(log, pane="", crashed=False):
    """(step, detail, failed, total) from Anaconda's log and screen. step
    indexes STEPS; failed is the error's line, or None; total is the
    packages' count once known."""
    at = 0
    for i, (_, queue) in enumerate(STEPS):
        if queue and f"Queue started: {queue} " in log:
            at = i
    if DONE in log:
        at = len(STEPS) - 1
    detail, total = "", ""
    if packages := PACKAGE.findall(log):
        name, done, total = packages[-1]
        detail = f"{done} of {total} · {name}" if at == 1 else ""
    failed = None
    if crashed:
        failed = "the installer stopped with an error"
    elif at < len(STEPS) - 1:
        failed = next((line.strip() for line in pane.splitlines() if ERROR.search(line)), None)
    return at, detail, failed, total


def disk():
    """The chosen disk and its size, as "vda · 64 GB"."""
    try:
        with open(CHOICE, encoding="utf-8") as f:
            name = re.search(r"--drives=(\S+)", f.read())[1]
        size = int(subprocess.run(["lsblk", "-bndo", "SIZE", f"/dev/{name}"],
                                  capture_output=True, text=True, check=True).stdout)
        return f"{name} · {size / 1024**3:.0f} GB"
    except (OSError, TypeError, ValueError, subprocess.CalledProcessError):
        return ""


def read():
    try:
        with open(LOG, encoding="utf-8", errors="replace") as f:
            log = f.read()
    except OSError:
        log = ""
    pane = subprocess.run(["tmux", "capture-pane", "-p", "-t", "anaconda:main"],
                          capture_output=True, text=True, check=False).stdout
    return reading(log, pane, bool(glob.glob("/tmp/anaconda-tb-*")))


def draw(look, tick, at, detail, failed, values):
    look.frame("Install › Installing", [], move=False, back=None)
    look.steps(ASKED, len(ASKED))
    look.header("Installing")
    for i, (name, _) in enumerate(STEPS):
        y = 12 + i
        if failed and i == at:
            look.put(y, [("r", "✗ "), ("b", f"{name:<12} "), ("r", failed[: W - 22])])
        elif i < at:
            look.put(y, [("g", "✓ "), ("", f"{name:<12} "), ("d", values.get(name, ""))])
        elif i == at:
            look.put(y, [("t", MARK[tick % len(MARK)] + " "), ("b", f"{name:<12} "),
                         ("d", detail or values.get(name, ""))])
        else:
            look.put(y, [("d", f"• {name}")])
    if failed:
        look.put(18, [("r", "The install stopped. Nothing else is written.")])
        look.put(22, [("k", " Enter "), ("", " Installer's details")], 2)
    else:
        look.put(22, [("t", SPIN[tick % len(SPIN)]), ("", f" Step {at + 1} of {len(STEPS)}: {STEPS[at][0]}")], 2)


def run(win):
    look = Look(win)
    values = {"Disk": disk(), "Settings": "accounts, network, firewall",
              "Restart": "remove the USB stick · restarting"}
    tick = 0
    while True:
        at, detail, failed, values["Packages"] = read()
        if tick % 20 == 0:
            win.clear()  # a kernel message printed over the screen goes at the next redraw
        draw(look, tick, at, detail, failed, values)
        k = look.key(wait=True)
        if failed and k in ENTER:
            subprocess.run(["chvt", "1"], check=False)
            return
        tick += 1


def self_test():
    start = "10:00:01,000 INF anaconda: Queue started: Installation queue (1)\n"
    assert reading(start) == (0, "", None, "")
    pkgs = start + ("10:00:02,000 INF anaconda: Queue started: Payload installation (5)\n"
                    "10:00:03,000 INF anaconda: Installing bash.x86_64 (1/512)\n"
                    "10:00:04,000 INF anaconda: Installing openvibes-console.x86_64 (214/512)\n")
    assert reading(pkgs) == (1, "214 of 512 · openvibes-console", None, "512")
    boot = pkgs + "10:05:00,000 INF anaconda: Queue started: Bootloader installation (8)\n"
    assert reading(boot) == (2, "", None, "512")
    assert reading(boot, "Installing boot loader\nAn error occurred: grub2-install failed\n")[2] == \
        "An error occurred: grub2-install failed"
    assert reading(boot, "perl-Errno and liberror-free names\n")[2] is None
    assert reading(boot, crashed=True)[2]
    conf = boot + "10:06:00,000 INF anaconda: Queue started: Configuration queue (10)\n"
    assert reading(conf)[0] == 3
    done = conf + f"10:07:00,000 INF anaconda: All tasks in the installation queue are done. {DONE}.\n"
    assert reading(done, "error in an old line") == (4, "", None, "512")
    openvibes_look.self_test()
    print("ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        sys.exit(0)
    args = sys.argv[1:]
    if args[:1] != ["--console"] or len(args) != 2:
        sys.exit(__doc__)
    openvibes_look.take_console(args[1])
    os.environ.setdefault("TERM", "linux")
    locale.setlocale(locale.LC_ALL, "")
    curses.wrapper(run)
