"""#749: the console behind a reverse proxy on another machine. A page under
Maintenance › Ports and addresses: whose word the console takes for who is
signing in, and the name people open."""
import sys

sys.path.insert(0, sys.argv[1])
from gen import ask, bar, header, pad, page, screen  # noqa: E402

HOST, NAME, PROXY, PUBLIC = "limebox", "limebox.lan", "192.168.1.20", "vibes.example.com"
PORTS = f"{HOST} · Maintenance › Ports and addresses"
HERE = f"{HOST} · Maintenance › Reverse proxy"


def rows(items, sel):
    body = []
    for i, (name, val) in enumerate(items):
        if i == sel:
            body.append(f"  {{s}}▸ {pad(name, 22)} {pad(val, 47)}{{/}}")
        else:
            body.append(f"    {pad(name, 22)} {{d}}{val}{{/}}")
        body.append("")
    return body[:-1]


def ports(value):
    items = [("Console", f"443 · https://{NAME}"), ("Agent connections", "18423"), ("Rule distribution", "18424"),
             ("Network devices", "514/udp"), ("Reverse proxy", value)]
    return screen(PORTS, [header("Ports and addresses"), ""] + rows(items, 4) +
                  ["", "    {d}For a web proxy in front of the console, on another machine.{/}"],
                  bar("{k} Enter {/} Open"))


def proxy(sel, address, public, lines, b=None, apply=None):
    items = [("Proxy address", address), ("Public name", public)]
    if apply:
        items.append(("Apply", apply))
    return screen(HERE, [header("Reverse proxy"), ""] + rows(items, sel) + [""] + ["    " + l for l in lines],
                  b or bar("{k} Enter {/} Change"))


def typing(what):
    return bar(f"{{b}}{what}:{{/}} type it  {{k}} Enter {{/}} Done", "{k} Esc {/} Cancel", nav=False)


ADDRESS = ["{d}Where the proxy connects from. Sign-ins through it show the user's own{/}",
           "{d}address, not the proxy's.{/}"]
PUBLICLY = ["{d}What people open in the browser. Links and single sign-on use it.{/}"]
CHANGED = [f"{{y}}▲ Single sign-on must allow the address https://{PUBLIC}.{{/}}",
           "{y}  Security keys made for the old name stop working: add them again.{/}"]

print(page("#749: the console behind a reverse proxy", "Reply per number: yes, or what to change.", [
    ("Maintenance › Ports and addresses", "One new row, at the end.", ports("none")),
    ("Enter", "Two values. Without a public name, the host name stays the one people open.",
     proxy(0, "none", f"{NAME} · the host name", ADDRESS)),
    ("Enter, type the address", "One or more, with commas; a network also works (10.0.0.0/24).",
     proxy(0, f"{PROXY}█", f"{NAME} · the host name", ADDRESS, typing("Proxy address"))),
    ("Something that is not an address", "Checked as you type. 0.0.0.0/0 is refused too: it would believe anyone.",
     proxy(0, "proxy.lan█", f"{NAME} · the host name",
           ["{r}✗ an IP address or a network, such as 192.168.1.20 or 10.0.0.0/24.{/}"], typing("Proxy address"))),
    ("The public name", "A port only when people type one.",
     proxy(1, PROXY, f"{PUBLIC}█", PUBLICLY, typing("Public name"), None)),
    ("On Apply", "Said only when the public name changes.",
     proxy(2, f"{PROXY} · was none", f"{PUBLIC} · was the host name", CHANGED, bar("{k} Enter {/} Apply"),
           "the console restarts")),
    ("Enter", "Starts on No when the public name changes, else on Yes.",
     proxy(2, f"{PROXY} · was none", f"{PUBLIC} · was the host name", CHANGED,
           ask("Change the public name?", yes=False), "the console restarts")),
    ("Done", "Back on the first page. An empty value turns each one off.", ports(f"{PUBLIC} · through {PROXY}")),
]))
