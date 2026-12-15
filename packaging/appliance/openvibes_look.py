"""The admin TUI's look for the appliance installer (#742): the logo, the
place and version under it, the steps, rows, and the boxed keys, in an 80x24
block in the middle of the console (docs/specs/tui-rework)."""

import curses
import fcntl
import glob
import os
import re
import subprocess
import termios

W, H = 80, 24
NAME_W = 22  # a row's name; its value follows
SHOWN = 4  # rows that fit, an empty line between them
OPEN = [
    " ██████╗ ██████╗ ███████╗███╗   ██╗",
    "██╔═══██╗██╔══██╗██╔════╝████╗  ██║",
    "██║   ██║██████╔╝█████╗  ██╔██╗ ██║",
    "██║   ██║██╔═══╝ ██╔══╝  ██║╚██╗██║",
    "╚██████╔╝██║     ███████╗██║ ╚████║",
    " ╚═════╝ ╚═╝     ╚══════╝╚═╝  ╚═══╝",
]
VIBES = [
    "██╗   ██╗██╗██████╗ ███████╗███████╗",
    "██║   ██║██║██╔══██╗██╔════╝██╔════╝",
    "██║   ██║██║██████╔╝█████╗  ███████╗",
    "╚██╗ ██╔╝██║██╔══██╗██╔══╝  ╚════██║",
    " ╚████╔╝ ██║██████╔╝███████╗███████║",
    "  ╚═══╝  ╚═╝╚═════╝ ╚══════╝╚══════╝",
]
# The TUI's colours, put in the Linux console's palette (it has 16, which
# can be anything): number, colour. 4 is the highlight, 5 a key's button.
PALETTE = {1: "f85149", 2: "3fb950", 4: "1f3a4a", 5: "30363d", 6: "36b9e0", 7: "c9d1d9",
           8: "8b949e", 14: "36b9e0", 15: "f0f6fc"}
# AlmaLinux's console font (eurlatgr) has no ▸ and no ○.
MARK, AHEAD = "»", "•"
MAX_TYPED = 200
ENTER = ("\n", "\r", curses.KEY_ENTER)
ESC = "\x1b"
ARROWS = {curses.KEY_UP: -1, curses.KEY_DOWN: 1}
ERASE = (curses.KEY_BACKSPACE, "\x7f", "\b")


def edited(text, k):
    """text after the key k when k edits it (Backspace or a character), else None."""
    if k in ERASE:
        return text[:-1]
    if isinstance(k, str) and k.isprintable() and len(text) < MAX_TYPED:
        return text + k
    return None


def moved(at, k, count):
    """The row after an arrow key k, or at."""
    return max(0, min(at + ARROWS.get(k, 0), count - 1))


def tail(text, room):
    """The end of a text being typed, with its cursor."""
    return text[-room:] + "█"


def version():
    """The release on this disk, from its admin package's file name."""
    for path in glob.glob("/run/install/repo/openvibes-repo/**/openvibes-admin-*.rpm", recursive=True):
        if found := re.match(r"openvibes-admin-(\d[^-]*)-", os.path.basename(path)):
            return "v" + found[1]
    return ""


def scroll(top, at, count, shown=SHOWN):
    """The first row shown: moved only as far as the highlight needs."""
    return max(0, min(max(min(top, at), at - shown + 1), count - shown))


def width(parts):
    return sum(len(text) for _, text in parts)


class Look:
    def __init__(self, win):
        self.win, self.version = win, version()
        curses.curs_set(0)
        curses.use_default_colors()
        if os.environ.get("TERM") == "linux":
            os.write(1, "".join(f"\033]P{n:X}{rgb}" for n, rgb in PALETTE.items()).encode())
        for number, colours in enumerate([(curses.COLOR_RED, -1), (curses.COLOR_GREEN, -1),
                                          (curses.COLOR_CYAN, -1), (curses.COLOR_WHITE, curses.COLOR_BLUE),
                                          (curses.COLOR_WHITE, curses.COLOR_MAGENTA)], 1):
            curses.init_pair(number, *colours)
        pair = curses.color_pair
        self.styles = {"": 0, "d": curses.A_DIM, "b": curses.A_BOLD, "r": pair(1), "g": pair(2),
                       "t": pair(3) | curses.A_BOLD, "s": pair(4) | curses.A_BOLD, "k": pair(5) | curses.A_BOLD}

    def put(self, y, parts, x=4):
        """[(style, text)] at column x of the block's line y, cut at its edge."""
        h, w = self.win.getmaxyx()
        y, left = y + max(0, (h - H) // 2), max(0, (w - W) // 2)
        for style, text in parts:
            text = text[: W - x]
            try:
                self.win.addstr(y, left + x, text, self.styles[style])
            except curses.error:
                pass  # curses complains about the console's last cell, drawn all the same
            x += len(text)

    def frame(self, title, keys, move=True, back="Back"):
        """Everything around a screen's own lines (8 to 20)."""
        self.win.erase()
        for y, (a, b) in enumerate(zip(OPEN, VIBES)):
            self.put(y, [("b", a), ("t", b)])
        self.put(6, [("d", title)])
        self.put(6, [("d", self.version)], W - 4 - len(self.version))
        line = [("k", " ↑↓ "), ("", " Move  ")] if move else []
        for key, what in keys:
            line += [("k", f" {key} "), ("", f" {what}  ")]
        right = [("k", " Esc "), ("", f" {back}")] if back else []
        self.put(21, [("d", "┌" + "─" * (W - 2) + "┐")], 0)
        self.put(22, [("d", "│")], 0)
        self.put(22, line, 2)
        self.put(22, right, W - 2 - width(right))
        self.put(22, [("d", "│")], W - 1)
        self.put(23, [("d", "└" + "─" * (W - 2) + "┘")], 0)

    def steps(self, names, at):
        parts = []
        for i, name in enumerate(names):
            parts += ([("g", "✓"), ("d", f" {name}  ")] if i < at else
                      [("t", "●"), ("b", f" {name}  ")] if i == at else [("d", f"{AHEAD} {name}  ")])
        self.put(8, parts)

    def header(self, name, y=10):
        self.put(y, [("t", "━━ "), ("b", name), ("t", " " + "━" * (W - 8 - len(name) - 4))])

    def row(self, y, name, value, chosen, name_w=NAME_W):
        """name may start with a ticked box. value is dim text, or a
        (style, text) of its own."""
        style, value = value if isinstance(value, tuple) else ("d", value)
        if chosen:
            text = f"{MARK} {name:<{name_w}} {value}"
            self.put(y, [("s", f"{text:<{W - 6}}"[: W - 6])], 2)
        elif name.startswith("[x]"):
            self.put(y, [("g", "[x]"), ("", f"{name[3:]:<{name_w - 3}} "), (style, value)])
        else:
            self.put(y, [("", f"{name:<{name_w}} "), (style, value)])

    def rows(self, rows, at, top, y=12, shown=SHOWN, gap=2, name_w=NAME_W):
        """rows of (name, value) from line y, with how many more there are
        above and below. Returns the new top."""
        top = scroll(top, at, len(rows), shown)
        if top:
            self.put(y - 1, [("d", f"↑ {top} more")])
        for i, (name, value) in enumerate(rows[top: top + shown]):
            self.row(y + i * gap, name, value, top + i == at, name_w)
        if (rest := len(rows) - top - shown) > 0:
            self.put(y + (shown - 1) * gap + 1, [("d", f"↓ {rest} more")])
        return top

    def help(self, text, problem=None):
        self.put(20, [("r", f"✗ {problem}")] if problem else [("d", text)])

    def key(self, wait=False):
        """The next key; with wait, None after half a second without one."""
        self.win.refresh()
        self.win.timeout(500 if wait else -1)
        try:
            return self.win.get_wch()
        except curses.error:
            return None


def take_console(n):
    """Runs on /dev/ttyN as its own session and shows that console (in %pre
    there is no terminal)."""
    os.setsid()
    fd = os.open(f"/dev/tty{int(n)}", os.O_RDWR)
    fcntl.ioctl(fd, termios.TIOCSCTTY, 1)
    for std in (0, 1, 2):
        os.dup2(fd, std)
    subprocess.run(["chvt", str(int(n))], check=True)


def self_test():
    assert all(len(line) == len(OPEN[0]) for line in OPEN)
    assert all(len(line) == len(VIBES[0]) for line in VIBES)
    # One row per step, and back up the same way.
    assert [scroll(0, at, 7) for at in (0, 3, 4, 6)] == [0, 0, 1, 3]
    assert scroll(3, 4, 7) == 3 and scroll(3, 2, 7) == 2 and scroll(3, 0, 2) == 0
    assert [moved(0, curses.KEY_UP, 3), moved(2, curses.KEY_DOWN, 3), moved(0, curses.KEY_DOWN, 3)] == [0, 2, 1]
    assert moved(1, "x", 3) == 1
