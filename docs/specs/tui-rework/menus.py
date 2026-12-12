import sys

sys.path.insert(0, sys.argv[1])
from gen import bar, header, menu, page, screen  # noqa: E402

# #782 decision 1: where everything sits. Three menus and two actions.
H = "openvibes-va"
STATUS = "    {g}●{/} All 8 services running", ""

HOME_NOW = [("Status", "health, services, logs"), ("Maintenance", "updates, repair, database, backup"),
            ("Appliance settings", "network, time, SSH, updates, OS access"), ("Log out", "")]
HOME = [("Status", "health, services, logs"),
        ("OpenVIBES", "update, repair, certificates, database, backup"),
        ("Appliance", "network, time, operating system updates"),
        ("Accounts", "2 administrators, 1 upload account"),
        ("Shell", "the operating system's command line"),
        ("Power", "restart, shut down"),
        ("Log out", "")]
OV = [("Update OpenVIBES", "up to date"), ("Repair", "check every step, fix what is wrong"),
      ("Ports and addresses", "console 443, agents 8443 and 8444"), ("Certificates", "agent CA until 2029-12-10"),
      ("Database", "PostgreSQL 17 · 1.2 GB"), ("Console sign-in", "single sign-on, two-step"),
      ("Back up", "last: today 03:00"), ("Reset", "back to a fresh install")]
AP = [("Network", "192.168.1.50 · DHCP"), ("Time", "in sync · Europe/Stockholm"),
      ("Updates", "OpenVIBES and security fixes · 03:00–05:00"),
      ("Operating system", "AlmaLinux 10.1 · 3 updates waiting")]
AC = [("lime", "administrator · password and 1 key"), ("anna", "administrator · 1 key"),
      ("nas-backup", "upload · 1 key"), ("Add an account", ""),
      ("SSH sign-in", "keys, and lime's password")]
PW = [("Restart", ""), ("Shut down", "")]


def m(title, items, sel, w, enter, shown=5):
    rest = len(items) - shown
    body = [header(title), ""] + menu(items[:shown], sel, w)
    if rest > 0:
        body.append(f"    {{d}}⭣ {rest} more{{/}}")
    return screen(f"{H} · {title}", body, bar(f"{{k}} Enter {{/}} {enter}"))


home_now = screen(H, [*STATUS, *menu(HOME_NOW, 0, 20)], bar("{k} Enter {/} Open"))
home = screen(H, [*menu(HOME, 0, 12)], bar("{k} Enter {/} Open"))

print(page("#782 decision 1: where everything sits",
           "Only the structure. Accounts and each page come next. Reply per number: yes, or what to change.", [
    ("Home today", "Maintenance mixes OpenVIBES and the OS; Appliance settings holds actions.", home_now),
    ("Home", "Each entry one kind of thing. Restart and Shut down under Power. (Seven rows: the status line moves to Status.)", home),
    ("OpenVIBES (was Maintenance)", "The platform only. Operating system moves out.", m("OpenVIBES", OV, 0, 20, "Open")),
    ("Appliance (was Appliance settings)", "Settings only. Updates and Operating system together.", m("Appliance", AP, 0, 18, "Open")),
    ("Accounts (new)", "Every account, its kind and keys. SSH sign-in, Login password and the SFTP drop move here.", m("Accounts", AC, 0, 16, "Open")),
    ("Power", "Asks before each, as today.", m("Power", PW, 0, 12, "Restart")),
]))
