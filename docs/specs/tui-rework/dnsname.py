"""#746 (Decision #743): Quick install, Choose what to install and
Certificates › Agent names say when DNS does not lead to this appliance. A
warning, never a refusal."""
import contextlib
import io
import sys

sys.path.insert(0, sys.argv[1])
with contextlib.redirect_stdout(io.StringIO()):
    import noca2
from gen import bar, header, pad, page, screen  # noqa: E402

HOST, NAME, IP = "openvibes-va", "openvibes-va.lime.lab", "192.168.1.50"
MISSING = [f"{{y}}▲ DNS does not know this name. Add it with the address {IP},{{/}}",
           "{y}  or let agents use the address.{/}"]
OTHER = [f"{{y}}▲ DNS gives 192.168.1.20, not this host ({IP}). Correct it there,{{/}}",
         "{y}  unless that is your proxy: agents then use the address.{/}"]


def rows(items, sel):
    body = []
    for i, (name, val) in enumerate(items):
        if i == sel:
            body.append(f"  {{s}}▸ {pad(name, 22)} {pad(val, 47)}{{/}}")
        else:
            body.append(f"    {pad(name, 22)} {{d}}{val}{{/}}")
        body.append("")
    return body[:-1]


def quick(sel, lines, name=NAME, keys="{k} Enter {/} Change", nav=True):
    items = [("Host name", name), ("Other names", "none"), ("Install", "everything else uses the defaults")]
    body = [header("Quick install: only what OpenVIBES cannot know"), ""] + rows(items, sel)
    return screen(f"{HOST} · Install › Quick install", body + [""] + ["    " + l for l in lines], bar(keys, nav=nav))


def names(sel, lines):
    items = [("Host name", NAME), ("Other names", "none"), ("Next", "ports")]
    body = [noca2.adv.steps_line(0), ""] + rows(items, sel) + [""] + ["    " + l for l in lines]
    return screen(f"{HOST} · Install › Names", body, bar("{k} Enter {/} Change"))


def agent_names(sel, lines):
    items = [("Host name", NAME), ("Address", f"{IP} · automatic"), ("Add a name", "an address or DNS name")]
    body = [header("Agent names"), ""] + rows(items, sel) + [""] + ["    " + l for l in lines]
    return screen(f"{HOST} · Maintenance › Certificates › Agent names", body, bar("{k} Enter {/} Change"))


if __name__ == "__main__":
    print(page("#746: say when the host name does not lead to this appliance (Decision #743)",
               "Reply per number: yes, or what to change.", [
        ("Quick install, the name is in DNS", "Looked up in the background when the screen opens and after a name is typed. One green line.",
         quick(0, [f"{{g}}✓{{/}} {{d}}DNS leads to this host ({IP}).{{/}}"])),
        ("The name is not in DNS", "Amber, on every row, so it is seen before Install. Install still works.",
         quick(0, MISSING)),
        ("DNS gives another address", "An old record, or a proxy in front of the console.",
         quick(2, OTHER, keys="{k} Enter {/} Install")),
        ("Choose what to install, step 1", "The same lines on Names; Next still goes on.", names(0, MISSING)),
        ("Maintenance › Certificates › Agent names", "The same lines, for a name added to DNS later or changed there. The Address row is #745's.",
         agent_names(0, MISSING)),
    ]))
