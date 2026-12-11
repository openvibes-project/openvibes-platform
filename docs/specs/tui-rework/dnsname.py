"""#746 (Decisions #743, #766: agents use the address, so the name is for
browsers): Quick install, Choose what to install and
Certificates › Names say when DNS does not lead to this appliance. A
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
           f"{{y}}  or open the console at https://{IP}.{{/}}"]
OTHER = [f"{{y}}▲ DNS gives 192.168.1.20, not this host ({IP}). Correct it there,{{/}}",
         "{y}  unless that is your proxy.{/}"]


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


def names_page(sel, lines):
    items = [("Host name", NAME), ("Address", f"{IP} · automatic"), ("Add a name", "an address or DNS name")]
    body = [header("Names"), ""] + rows(items, sel) + [""] + ["    " + l for l in lines]
    return screen(f"{HOST} · Maintenance › Certificates › Names", body, bar("{k} Enter {/} Change"))


if __name__ == "__main__":
    print(page("#746: say when the host name does not lead to this appliance (Decisions #743, #766)",
               "Reply per number: yes, or what to change.", [
        ("Quick install, the help line", "Was: The name agents and browsers use. Shown until DNS has answered, and when it does not.",
         quick(0, [f"{{d}}The name browsers use. Agents use this host's address, {IP}.{{/}}"])),
        ("The name is not in DNS", "Was: or let agents use the address.", quick(0, MISSING)),
        ("DNS gives another address", "Was: unless that is your proxy: agents then use the address.",
         quick(2, OTHER, keys="{k} Enter {/} Install")),
        ("Maintenance › Certificates › Names", "The page was Agent names. Agents installed with a name before still need these names.",
         names_page(0, MISSING)),
    ]))
