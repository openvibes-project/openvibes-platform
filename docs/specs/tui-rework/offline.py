"""#568: offline updates on the appliance, per Decision #664: the same
signed update file as online, uploaded into an SFTP account that can only
drop files (keys only, no shell, cannot read, list or delete), then the
same check and install as Maintenance › Update OpenVIBES."""

import sys

sys.path.insert(0, sys.argv[1])
import gen  # noqa: E402
from gen import ask, bar, checkbar, header, menu, page, screen  # noqa: E402



def box(lines):
    """The paste box, as certs4b.py's (importing it would print its page)."""
    return (["  {d}┌{/}" + "{d}─{/}" * 70 + "{d}┐{/}"]
            + ["  {d}│{/} " + line + " " * (68 - len(line)) + " {d}│{/}" for line in lines]
            + ["  {d}└{/}" + "{d}─{/}" * 70 + "{d}┘{/}", ""])


gen.UPDATE = None
gen.VERSION = "v0.3.2"
HOST = "openvibes-va"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGk3…Qx9 lime@laptop"

SETTINGS = [("Network", "192.168.1.50 · DHCP · openvibes-va.lime.lab"),
            ("Time", "in sync · pool.ntp.org · Europe/Stockholm"),
            ("SSH", "keys, and the first account's password"),
            ("Updates", "OpenVIBES and security fixes · 03:00–05:00"),
            ("Offline updates", "off · an SFTP account for update files"),
            ("Login password", "change it for this account"),
            ("OS access", "the operating system's command line"),
            ("Restart", ""), ("Shut down", "")]


def settings(sel, top):
    shown = 5
    body = [header("Appliance settings"), f"    {{d}}⭡ {top} more{{/}}" if top else ""]
    body += menu(SETTINGS[top:top + shown], sel - top, 20)
    rest = len(SETTINGS) - top - shown
    body.append(f"    {{d}}⭣ {rest} more{{/}}" if rest > 0 else "")
    return screen(f"{HOST} · Appliance settings", body, bar("{k} Enter {/} Open"))


INTRO = ["    Without internet, upload the update file to this appliance over SFTP.",
         "    {d}The account can only drop files: no shell, no reading, no listing.{/}", ""]
HELP = {
    "off": "Turns on an SFTP account, openvibes-drop, that only takes files.",
    "on": "Turns on an SFTP account, openvibes-drop, that only takes files.",
    "keys": "Keys only, no passwords: paste the public key of whoever uploads.",
    "apply": "Turns the account on. Nothing else can sign in with it.",
}


def offline(sel, on=False, keys="{y}none yet{/}", apply="nothing changed", help_=None, b=None, star=False):
    tick = "{g}[x]{/}" if on else "[ ]"
    rows = [(("* " if star else "") + f"{tick} SFTP drop account", "openvibes-drop" if on else "off")]
    if on:
        rows += [("Keys", keys), ("Apply", apply)]
    rows = [(n.replace("{g}", "").replace("{/}", "") if i == sel else n, v) for i, (n, v) in enumerate(rows)]
    body = [header("Offline updates"), ""] + INTRO + menu(rows, sel, 26) + ["", f"    {{d}}{help_}{{/}}"]
    return screen(f"{HOST} · Appliance settings › Offline updates", body, b or checkbar())


pasted = screen(f"{HOST} · Appliance settings › Offline updates › Keys", [
    header("Add a public key"), "",
    "    {d}One line, as in id_ed25519.pub. Whoever has its private key can upload.{/}", ""]
    + box([KEY]) + ["    {g}✓{/} ed25519 · lime@laptop"],
    bar("{k} Enter {/} Add it", "{k} Esc {/} Cancel", nav=False))

KEYS = [("lime@laptop", "ed25519 · added 5 Dec"), ("ops@desk", "rsa 4096 · added 5 Dec"), ("Add a key", "paste one more")]
keys_page = screen(f"{HOST} · Appliance settings › Offline updates › Keys", [
    header("Keys"), ""] + menu(KEYS, 1, 26) + ["", "    {d}Enter on a key removes it (asks first).{/}"],
    ask("Remove the key ops@desk?", yes=False))


def done():
    body = [header("Offline updates"), "",
            "    {g}✓ The SFTP drop is on{/}", "",
            "    Upload the update file with any SFTP client (FileZilla, WinSCP):",
            "      {b}Host{/} 192.168.1.50 · {b}port{/} 22 · {b}user{/} openvibes-drop · your key",
            "      Put openvibes-appliance-update-0.3.3.tar in the top folder.", "",
            "    {d}Maintenance › Update OpenVIBES then offers it.{/}"]
    return screen(f"{HOST} · Appliance settings › Offline updates", body,
                  bar("{k} Enter {/} Back", "", nav=False))


HOME = [("Status", "health, services, logs"),
        ("Maintenance", "updates, repair, database, backup"),
        ("Appliance settings", "network, time, SSH, updates, OS access"), ("Log out", "")]
home = screen(f"{HOST} · lime",
              ["    {g}●{/} All 8 services running   {y}▲{/} 0.3.3 installs tonight, 03:00–05:00", ""]
              + menu(HOME, 0, 20), bar("{k} Enter {/} Open", "{k} ? {/}"))

DROP_INFO = ["    v0.3.2 installed · {y}0.3.3 in the drop{/} {d}· uploaded 5 Dec 21:40{/}",
             "    {d}GitHub cannot be reached; the file in the drop is used instead.{/}", ""]


def update(sel, b):
    rows = [("{g}[x]{/} Back up first", "/var/lib/openvibes/backups, a new file each time"),
            ("Update now", "checks the file's signature, then installs"),
            ("Check again", "asks GitHub, then looks in the drop")]
    rows = [(n.replace("{g}", "").replace("{/}", "") if i == sel else n, v) for i, (n, v) in enumerate(rows)]
    body = [header("Update OpenVIBES"), ""] + DROP_INFO + menu(rows, sel, 22)
    return screen(f"{HOST} · Maintenance › Update OpenVIBES", body, b)


STEPS = ["Check its signature", "Back up", "Stop services", "Install packages",
         "Update the database", "Start services", "Ready"]


def progress(done_, detail, finished=False):
    body = [header("Updating to 0.3.3"), ""]
    for i, s in enumerate(STEPS):
        if i < done_ or finished:
            body.append(f"    {{g}}✓{{/}} {s}")
        elif i == done_:
            body.append(f"    {{t}}⠹{{/}} {{b}}{s}{{/}}  {{d}}{detail}{{/}}")
        else:
            body.append(f"    {{d}}· {s}{{/}}")
    if finished:
        body += ["", "    {g}✓ Updated to 0.3.3 · everything is ready (3 min 50 s){/}",
                 "    {d}The file left the drop.{/}"]
        return screen(f"{HOST} · Maintenance › Update OpenVIBES", body,
                      bar("{k} Enter {/} Back to Maintenance", "", nav=False))
    return screen(f"{HOST} · Maintenance › Update OpenVIBES", body,
                  bar(f"{{t}}⠹{{/}} Step {done_ + 1} of {len(STEPS)}: {STEPS[done_]}", "", nav=False))


bad = screen(f"{HOST} · Maintenance › Update OpenVIBES", [
    header("Updating to 0.3.3"), "",
    "    {r}✗{/} Check its signature", "    {d}· Back up{/}", "    {d}· Stop services{/}", "",
    "    {r}✗ The file in the drop is not signed by OpenVIBES: nothing changed.{/}",
    "    {d}It was deleted from the drop. Upload the file from the release page.{/}"],
    bar("{k} Enter {/} Back", "", nav=False))

print(page("Appliance: offline updates over an SFTP drop (#568)",
           "Key by key. Reply per number: yes, or what to change.", [
    ("Appliance settings", "A new entry under Updates.", settings(4, 1)),
    ("Enter: Offline updates", "Off as the appliance comes; the first account has no drop.",
     offline(0, help_=HELP["off"])),
    ("Space: on", "The account name is fixed. It needs a key before Apply does anything.",
     offline(0, on=True, apply="add a key first", help_=HELP["on"], star=True)),
    ("⭣, Enter on Keys: paste one", "As every paste box: checked at once.", pasted),
    ("Enter: added", "", offline(2, on=True, keys="1 · lime@laptop", apply="1 change: turn it on",
                                 help_=HELP["apply"], star=True, b=bar("{k} Enter {/} Apply"))),
    ("Enter on Apply: the question", "",
     offline(2, on=True, keys="1 · lime@laptop", apply="1 change: turn it on", help_=HELP["apply"],
             star=True, b=ask("Turn on the SFTP drop?", "keys only, drop only"))),
    ("Done", "Where to upload, with any SFTP client; no command to type.", done()),
    ("Later: Enter on Keys, with two", "Each key on its own row; removing asks first, on No.", keys_page),
    ("Home, after an upload", "With New OpenVIBES releases on (Updates), a file in the drop installs in the "
     "window as a downloaded one would.", home),
    ("Maintenance › Update OpenVIBES, offline", "The file in the drop instead of GitHub's.",
     update(1, bar("{k} Enter {/} Update now"))),
    ("Enter, Yes: updating", "No download: the signature check comes first.", progress(0, "SHA256SUMS, 214 files")),
    ("Done", "The file is deleted from the drop once installed.", progress(0, "", finished=True)),
    ("A file that is not signed", "Stops at the first step; nothing changed, the file is deleted.", bad),
]))
