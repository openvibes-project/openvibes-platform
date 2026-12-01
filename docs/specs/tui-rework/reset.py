"""#667: on the appliance, Maintenance › Uninstall is Reset: OpenVIBES' data
and settings go, the appliance itself stays (this menu, its accounts,
Appliance settings, the package source on the disk), and Setup opens next."""

import sys

sys.path.insert(0, sys.argv[1])
import gen  # noqa: E402
from gen import ask, bar, header, menu, page, screen  # noqa: E402

gen.UPDATE = None
gen.VERSION = "v0.3.2"
HOST = "openvibes-va"

MAINT = [("Update OpenVIBES", "up to date"),
         ("Operating system", "AlmaLinux 10.1 · up to date"),
         ("Repair", "check every step, fix what is wrong"),
         ("Optional parts", "agent on this host · assistant"),
         ("Ports and addresses", "console 443, agents 8443 and 8444, devices 514"),
         ("Certificates", "own CA · until 2027-11-27"),
         ("Database", "schema, size, automatic clean-up"),
         ("Console sign-in", "reset the admin password, turn single sign-on off"),
         ("Back up", "save the database to a folder you choose"),
         ("Reset", "back to a fresh appliance, as after the install")]


def maint(sel, top):
    shown = 5
    body = [header("Maintenance"), f"    {{d}}⭡ {top} more{{/}}" if top else ""]
    body += menu(MAINT[top:top + shown], sel - top, 20)
    rest = len(MAINT) - top - shown
    body.append(f"    {{d}}⭣ {rest} more{{/}}" if rest > 0 else "")
    return screen(f"{HOST} · Maintenance", body, bar("{k} Enter {/} Open"))


WHAT = ["    Deletes findings, alarms, cases, users, certificates, keys, settings.",
        "    {d}Stays: this menu, its accounts, Appliance settings, the packages.{/}"]
HELP = ["Ticked because you backed up last time.",
        "{g}✓{/} {d}41 GB free. Enter chooses another folder.{/}",
        "Off: they stay, for a restore. The backup made now always stays.",
        "Type openvibes-va exactly; a tick shows when it matches.",
        "Setup opens next and installs from the disk, no internet needed."]


def reset(sel, top, typed="", typing=False, delete=False, b=None):
    tick = "{g}[x]{/}"
    confirm = typed + ("█" if typing else "") + (" {g}✓{/}" if typed == HOST else "")
    rows = [(f"{tick} Back up first", ""),
            ("Save in folder", "/srv/backup"),
            (f"{tick if delete else '[ ]'} Delete old backups", "3 in /srv/backup · 1.2 GB"),
            (f"Type {HOST} to confirm", confirm),
            ("Reset", "")]
    rows = [(n.replace("{g}", "").replace("{/}", "") if i == sel else n, v) for i, (n, v) in enumerate(rows)]
    shown = 3
    body = [header("Reset"), ""] + WHAT + ["", f"    {{d}}⭡ {top} more{{/}}" if top else ""]
    body += menu(rows[top:top + shown], sel - top, 30)
    rest = len(rows) - top - shown
    body.append(f"    {{d}}⭣ {rest} more{{/}}" if rest > 0 else "")
    h = HELP[sel]
    body.append("    " + (h if h.startswith("{") else f"{{d}}{h}{{/}}"))
    return screen(f"{HOST} · Maintenance › Reset", body,
                  b or bar("{k} Space {/} Select/deselect  {k} Enter {/} Confirm"))


STEPS = ["Database backup", "Stop and disable services", "Close firewall ports",
         "Remove the platform's packages", "Delete the data and settings"]


def run(done, detail=""):
    body = [header("Resetting"), ""]
    for i, step in enumerate(STEPS):
        if i < done:
            body.append(f"    {{g}}✓{{/}} {step}")
        elif i == done:
            body.append(f"    {{t}}⠹{{/}} {{b}}{step}{{/}}  {{d}}{detail}{{/}}")
        else:
            body.append(f"    {{d}}· {step}{{/}}")
    if done < len(STEPS):
        b = bar("{t}⠹{/} " + f"Step {done + 1} of {len(STEPS)}: {STEPS[done]}", "", nav=False)
    else:
        body += ["", "    {g}✓ The appliance is reset{/}  {d}(1 min 40 s){/}", "",
                 "    {d}Backup: /srv/backup/openvibes-backup-2026-12-01-1712.dump.{/}",
                 "    {d}Copy it off this appliance. Agents must be enrolled again.{/}"]
        b = bar("{k} Enter {/} Open Setup", "", nav=False)
    return screen(f"{HOST} · Maintenance › Reset", body, b)


WELCOME = [("Choose what to install", "components, names, ports"),
           ("Quick install", "everything, with default names and ports"),
           ("Log out", "")]
welcome = screen(f"{HOST} · lime", ["    This host does not run OpenVIBES yet.", ""] + menu(WELCOME, 0, 24),
                 bar("{k} Enter {/} Open", "{k} ? {/}"))

TYPE_BAR = bar("{b}Type the host name:{/} " + HOST + "  {k} Enter {/} Done", "{k} Esc {/} Cancel", nav=False)

print(page("Appliance: Maintenance › Reset instead of Uninstall (#667)",
           "Key by key. Reply per number: yes, or what to change.", [
    ("Maintenance, ⭣ to the last entry", "On the appliance, Uninstall is Reset. Off the appliance nothing changes.",
     maint(9, 5)),
    ("Enter: Reset", "No Keep the data / Remove everything choice: Reset always deletes "
     "OpenVIBES' data. Back up first as in Update (ticked here because you did last time).",
     reset(0, 0)),
    ("⭣ twice: Delete old backups", "Off by default: earlier backups stay unless you ask.",
     reset(2, 0)),
    ("⭣: type the host name, as Remove everything did", "Enter starts typing; the tick shows when it matches.",
     reset(3, 1, typed="openvibes-va", typing=True, b=TYPE_BAR)),
    ("Enter, ⭣ to Reset, Enter: the question", "Starts on No, as every removal does (approved.md 47).",
     reset(4, 2, typed=HOST, b=ask("Reset this appliance?", "backup first", yes=False))),
    ("⭠, Enter on Yes", "The steps as Uninstall's; the admin tool and the appliance's own parts stay.",
     run(3, "openvibes-console, -ingest, …")),
    ("Done", "Where the backup is, and what it means for the agents.", run(5)),
    ("Enter: Setup", "As after the install: Setup from the start, packages from the disk. "
     "Log out instead of Quit, as on the appliance's Home.", welcome),
]))
